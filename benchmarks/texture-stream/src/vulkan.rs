//! Headless, bounded Vulkan image uploads. No surfaces, windows, or display APIs.
//!
//! Input chunks are sequential whole texel rows (or BC block rows). A successful `upload_chunk`
//! copies the caller's bytes before returning, so the decoder lease may then be
//! released. A ticket completes only after its Vulkan fence is observed signaled.
//! `completed_at` is that CPU observation time, not a GPU hardware timestamp.

use anyhow::{Context, Result, bail, ensure};
use ash::{Entry, vk};
use std::{
    ffi::{CStr, CString},
    ptr,
    time::Instant,
};

const IMAGE_BUDGET: u64 = 1 << 30;
const STAGING_BUDGET: usize = 256 << 20;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct TextureHandle(pub usize);

#[derive(Clone, Debug)]
pub struct TextureInfo {
    pub width: u32,
    pub height: u32,
    pub dxgi: u32,
    /// One for flat uncompressed texels; four for BC compressed blocks.
    pub block_height: u32,
    pub row_bytes: usize,
    pub byte_len: usize,
    pub allocation_bytes: u64,
}

#[derive(Clone, Debug)]
pub struct Completion {
    pub ticket: u64,
    pub texture: TextureHandle,
    pub final_chunk: bool,
    pub submitted_at: Instant,
    pub completed_at: Instant,
}

struct ContextOwner {
    // Keep the dynamic loader alive through destruction of all Vulkan objects.
    _entry: Entry,
    instance: ash::Instance,
    device: Option<ash::Device>,
}

impl Drop for ContextOwner {
    fn drop(&mut self) {
        // SAFETY: Uploader destroys its resources before this owner; no callers
        // can access these handles while Drop holds exclusive access.
        unsafe {
            if let Some(device) = &self.device {
                let _ = device.device_wait_idle();
                device.destroy_device(None);
            }
            self.instance.destroy_instance(None);
        }
    }
}

struct Buffer {
    device: ash::Device,
    buffer: vk::Buffer,
    memory: vk::DeviceMemory,
    mapped: *mut u8,
    size: usize,
}

impl Drop for Buffer {
    fn drop(&mut self) {
        // SAFETY: enclosing uploader waits for GPU use before dropping buffers.
        unsafe {
            if !self.mapped.is_null() {
                self.device.unmap_memory(self.memory);
            }
            self.device.destroy_buffer(self.buffer, None);
            if self.memory != vk::DeviceMemory::null() {
                self.device.free_memory(self.memory, None);
            }
        }
    }
}

struct Texture {
    device: ash::Device,
    image: vk::Image,
    memory: vk::DeviceMemory,
    info: TextureInfo,
    submitted_bytes: usize,
}

impl Drop for Texture {
    fn drop(&mut self) {
        // SAFETY: enclosing uploader waits for GPU use before dropping images.
        unsafe {
            self.device.destroy_image(self.image, None);
            if self.memory != vk::DeviceMemory::null() {
                self.device.free_memory(self.memory, None);
            }
        }
    }
}

struct Slot {
    device: ash::Device,
    staging: Buffer,
    command: vk::CommandBuffer,
    fence: vk::Fence,
    pending: Option<Completion>,
}

impl Drop for Slot {
    fn drop(&mut self) {
        // SAFETY: uploader waits for all submissions before dropping slots.
        unsafe {
            self.device.destroy_fence(self.fence, None);
        }
    }
}

pub struct Uploader {
    context: ContextOwner,
    physical: vk::PhysicalDevice,
    memory_properties: vk::PhysicalDeviceMemoryProperties,
    queue: vk::Queue,
    pool: vk::CommandPool,
    slots: Vec<Slot>,
    textures: Vec<Texture>,
    next_ticket: u64,
    chunk_size: usize,
    image_bytes: u64,
    pub device_name: String,
}

impl Uploader {
    /// Selects a physical device whose name contains `device_name`, with no fallback.
    pub fn new(device_name: &str, staging_slots: usize, chunk_size: usize) -> Result<Self> {
        ensure!(!device_name.is_empty(), "an explicit GPU name is required");
        ensure!(
            (1..=128).contains(&staging_slots),
            "invalid staging slot count"
        );
        ensure!(
            chunk_size > 0
                && chunk_size
                    .checked_mul(staging_slots)
                    .is_some_and(|bytes| bytes <= STAGING_BUDGET),
            "staging exceeds 256 MiB"
        );
        // SAFETY: ash loads only the system Vulkan loader; no display API is used.
        let entry = unsafe { Entry::load() }.context("load Vulkan loader")?;
        let app_name = CString::new("texture-stream-headless")?;
        let app = vk::ApplicationInfo::default()
            .application_name(&app_name)
            .api_version(vk::API_VERSION_1_1);
        let instance_info = vk::InstanceCreateInfo::default().application_info(&app);
        // SAFETY: create-info pointers refer to live local values for this call.
        let instance = unsafe { entry.create_instance(&instance_info, None) }
            .context("create headless Vulkan instance")?;
        let mut context = ContextOwner {
            _entry: entry,
            instance,
            device: None,
        };
        // SAFETY: instance is alive and these are read-only driver queries.
        let devices = unsafe { context.instance.enumerate_physical_devices() }?;
        let mut selected = None;
        let mut available = Vec::new();
        for physical in devices {
            let props = unsafe { context.instance.get_physical_device_properties(physical) };
            // SAFETY: Vulkan guarantees device_name is null terminated.
            let name = unsafe { CStr::from_ptr(props.device_name.as_ptr()) }
                .to_string_lossy()
                .into_owned();
            available.push(name.clone());
            if name.contains(device_name) {
                ensure!(
                    selected.is_none(),
                    "GPU selector {device_name:?} is ambiguous"
                );
                selected = Some((physical, name));
            }
        }
        let (physical, name) = selected.with_context(|| {
            format!(
                "GPU {device_name:?} not found; available: {}",
                available.join(", ")
            )
        })?;
        let features = unsafe { context.instance.get_physical_device_features(physical) };
        ensure!(
            features.texture_compression_bc == vk::TRUE,
            "selected GPU lacks BC textures"
        );
        let families = unsafe {
            context
                .instance
                .get_physical_device_queue_family_properties(physical)
        };
        let queue_family = families
            .iter()
            .position(|family| {
                family.queue_count > 0 && family.queue_flags.contains(vk::QueueFlags::GRAPHICS)
            })
            .context("selected GPU has no graphics-capable transfer queue")?
            as u32;
        let priorities = [1.0];
        let queues = [vk::DeviceQueueCreateInfo::default()
            .queue_family_index(queue_family)
            .queue_priorities(&priorities)];
        let enabled = vk::PhysicalDeviceFeatures::default().texture_compression_bc(true);
        let device_info = vk::DeviceCreateInfo::default()
            .queue_create_infos(&queues)
            .enabled_features(&enabled);
        let device = unsafe { context.instance.create_device(physical, &device_info, None) }
            .context("create selected Vulkan device")?;
        context.device = Some(device);
        let device = context.device.as_ref().unwrap();
        let queue = unsafe { device.get_device_queue(queue_family, 0) };
        let memory_properties = unsafe {
            context
                .instance
                .get_physical_device_memory_properties(physical)
        };
        let mut uploader = Self {
            context,
            physical,
            memory_properties,
            queue,
            pool: vk::CommandPool::null(),
            slots: Vec::new(),
            textures: Vec::new(),
            next_ticket: 1,
            chunk_size,
            image_bytes: 0,
            device_name: name,
        };
        let pool_info = vk::CommandPoolCreateInfo::default()
            .queue_family_index(queue_family)
            .flags(vk::CommandPoolCreateFlags::RESET_COMMAND_BUFFER);
        uploader.pool = unsafe { uploader.device().create_command_pool(&pool_info, None) }?;
        for _ in 0..staging_slots {
            let staging = uploader.host_buffer(chunk_size, vk::BufferUsageFlags::TRANSFER_SRC)?;
            let command_info = vk::CommandBufferAllocateInfo::default()
                .command_pool(uploader.pool)
                .level(vk::CommandBufferLevel::PRIMARY)
                .command_buffer_count(1);
            let command = unsafe { uploader.device().allocate_command_buffers(&command_info) }?[0];
            let fence = unsafe {
                uploader
                    .device()
                    .create_fence(&vk::FenceCreateInfo::default(), None)
            }?;
            uploader.slots.push(Slot {
                device: uploader.device().clone(),
                staging,
                command,
                fence,
                pending: None,
            });
        }
        Ok(uploader)
    }

    fn device(&self) -> &ash::Device {
        self.context.device.as_ref().unwrap()
    }

    fn memory_type(&self, bits: u32, flags: vk::MemoryPropertyFlags) -> Result<u32> {
        (0..self.memory_properties.memory_type_count)
            .find(|&i| {
                bits & (1 << i) != 0
                    && self.memory_properties.memory_types[i as usize]
                        .property_flags
                        .contains(flags)
            })
            .context("required Vulkan memory type unavailable")
    }

    fn host_buffer(&self, size: usize, usage: vk::BufferUsageFlags) -> Result<Buffer> {
        let info = vk::BufferCreateInfo::default()
            .size(size as u64)
            .usage(usage)
            .sharing_mode(vk::SharingMode::EXCLUSIVE);
        let buffer = unsafe { self.device().create_buffer(&info, None) }?;
        let mut result = Buffer {
            device: self.device().clone(),
            buffer,
            memory: vk::DeviceMemory::null(),
            mapped: ptr::null_mut(),
            size,
        };
        let requirements = unsafe { self.device().get_buffer_memory_requirements(buffer) };
        let memory_type = self.memory_type(
            requirements.memory_type_bits,
            vk::MemoryPropertyFlags::HOST_VISIBLE | vk::MemoryPropertyFlags::HOST_COHERENT,
        )?;
        let allocation = vk::MemoryAllocateInfo::default()
            .allocation_size(requirements.size)
            .memory_type_index(memory_type);
        result.memory = unsafe { self.device().allocate_memory(&allocation, None) }?;
        unsafe {
            self.device().bind_buffer_memory(buffer, result.memory, 0)?;
            result.mapped = self
                .device()
                .map_memory(result.memory, 0, size as u64, vk::MemoryMapFlags::empty())?
                .cast();
        }
        Ok(result)
    }

    pub fn create_texture(&mut self, width: u32, height: u32, dxgi: u32) -> Result<TextureHandle> {
        let (format, block_bytes, block_height) = texture_format(dxgi)?;
        let (row_bytes, byte_len) = texture_layout(width, height, block_bytes, block_height)?;
        ensure!(
            row_bytes <= self.chunk_size,
            "texture row exceeds staging slot"
        );
        let props = unsafe {
            self.context
                .instance
                .get_physical_device_properties(self.physical)
        };
        ensure!(
            width <= props.limits.max_image_dimension2_d
                && height <= props.limits.max_image_dimension2_d,
            "texture exceeds selected GPU dimensions"
        );
        let format_props = unsafe {
            self.context
                .instance
                .get_physical_device_format_properties(self.physical, format)
        };
        ensure!(
            format_props.optimal_tiling_features.contains(
                vk::FormatFeatureFlags::SAMPLED_IMAGE
                    | vk::FormatFeatureFlags::TRANSFER_DST
                    | vk::FormatFeatureFlags::TRANSFER_SRC
            ),
            "selected GPU lacks sampled transfer support for DXGI {dxgi}"
        );
        let image_info = vk::ImageCreateInfo::default()
            .image_type(vk::ImageType::TYPE_2D)
            .format(format)
            .extent(vk::Extent3D {
                width,
                height,
                depth: 1,
            })
            .mip_levels(1)
            .array_layers(1)
            .samples(vk::SampleCountFlags::TYPE_1)
            .tiling(vk::ImageTiling::OPTIMAL)
            .usage(
                vk::ImageUsageFlags::SAMPLED
                    | vk::ImageUsageFlags::TRANSFER_DST
                    | vk::ImageUsageFlags::TRANSFER_SRC,
            )
            .sharing_mode(vk::SharingMode::EXCLUSIVE)
            .initial_layout(vk::ImageLayout::UNDEFINED);
        let image = unsafe { self.device().create_image(&image_info, None) }?;
        let mut texture = Texture {
            device: self.device().clone(),
            image,
            memory: vk::DeviceMemory::null(),
            info: TextureInfo {
                width,
                height,
                dxgi,
                block_height,
                row_bytes,
                byte_len,
                allocation_bytes: 0,
            },
            submitted_bytes: 0,
        };
        let requirements = unsafe { self.device().get_image_memory_requirements(image) };
        ensure!(
            self.image_bytes
                .checked_add(requirements.size)
                .is_some_and(|v| v <= IMAGE_BUDGET),
            "texture allocations exceed 1 GiB VRAM budget"
        );
        let memory_type = self.memory_type(
            requirements.memory_type_bits,
            vk::MemoryPropertyFlags::DEVICE_LOCAL,
        )?;
        let allocation = vk::MemoryAllocateInfo::default()
            .allocation_size(requirements.size)
            .memory_type_index(memory_type);
        texture.memory = unsafe { self.device().allocate_memory(&allocation, None) }?;
        unsafe { self.device().bind_image_memory(image, texture.memory, 0) }?;
        texture.info.allocation_bytes = requirements.size;
        self.image_bytes += requirements.size;
        let handle = TextureHandle(self.textures.len());
        self.textures.push(texture);
        Ok(handle)
    }

    pub fn texture_info(&self, handle: TextureHandle) -> Result<&TextureInfo> {
        Ok(&self
            .textures
            .get(handle.0)
            .context("invalid texture handle")?
            .info)
    }

    pub fn allocated_image_bytes(&self) -> u64 {
        self.image_bytes
    }

    /// Returns None if every staging slot is busy. Call poll_completed and retry.
    /// The caller's bytes have been copied by the time Some(ticket) is returned.
    pub fn upload_chunk(
        &mut self,
        handle: TextureHandle,
        offset: usize,
        bytes: &[u8],
    ) -> Result<Option<u64>> {
        let texture = self
            .textures
            .get(handle.0)
            .context("invalid texture handle")?;
        validate_chunk(
            &texture.info,
            texture.submitted_bytes,
            offset,
            bytes.len(),
            self.chunk_size,
        )?;
        let Some(index) = self.slots.iter().position(|slot| slot.pending.is_none()) else {
            return Ok(None);
        };
        let final_chunk = offset + bytes.len() == texture.info.byte_len;
        let first_chunk = offset == 0;
        let image = texture.image;
        let first_block_row = offset / texture.info.row_bytes;
        let block_rows = bytes.len() / texture.info.row_bytes;
        let y = (first_block_row * texture.info.block_height as usize) as u32;
        let extent = vk::Extent3D {
            width: texture.info.width,
            height: ((block_rows * texture.info.block_height as usize) as u32)
                .min(texture.info.height - y),
            depth: 1,
        };
        let slot = &self.slots[index];
        let device = self.device();
        // SAFETY: this slot has no pending submission; mapped allocation is at
        // least chunk_size bytes, validated above, and does not alias input.
        unsafe {
            ptr::copy_nonoverlapping(bytes.as_ptr(), slot.staging.mapped, bytes.len());
            device.reset_fences(&[slot.fence])?;
            device.reset_command_buffer(slot.command, vk::CommandBufferResetFlags::empty())?;
            device.begin_command_buffer(
                slot.command,
                &vk::CommandBufferBeginInfo::default()
                    .flags(vk::CommandBufferUsageFlags::ONE_TIME_SUBMIT),
            )?;
            if first_chunk {
                transition(
                    device,
                    slot.command,
                    image,
                    vk::ImageLayout::UNDEFINED,
                    vk::ImageLayout::TRANSFER_DST_OPTIMAL,
                    vk::AccessFlags::empty(),
                    vk::AccessFlags::TRANSFER_WRITE,
                    vk::PipelineStageFlags::TOP_OF_PIPE,
                    vk::PipelineStageFlags::TRANSFER,
                );
            }
            let region = vk::BufferImageCopy::default()
                .image_subresource(image_layers())
                .image_offset(vk::Offset3D {
                    x: 0,
                    y: y as i32,
                    z: 0,
                })
                .image_extent(extent);
            device.cmd_copy_buffer_to_image(
                slot.command,
                slot.staging.buffer,
                image,
                vk::ImageLayout::TRANSFER_DST_OPTIMAL,
                &[region],
            );
            if final_chunk {
                transition(
                    device,
                    slot.command,
                    image,
                    vk::ImageLayout::TRANSFER_DST_OPTIMAL,
                    vk::ImageLayout::SHADER_READ_ONLY_OPTIMAL,
                    vk::AccessFlags::TRANSFER_WRITE,
                    vk::AccessFlags::SHADER_READ,
                    vk::PipelineStageFlags::TRANSFER,
                    vk::PipelineStageFlags::ALL_COMMANDS,
                );
            }
            device.end_command_buffer(slot.command)?;
        }
        let ticket = self.next_ticket;
        let next_ticket = ticket.checked_add(1).context("upload ticket overflow")?;
        let commands = [slot.command];
        let submit = vk::SubmitInfo::default().command_buffers(&commands);
        let submitted_at = Instant::now();
        unsafe { device.queue_submit(self.queue, &[submit], slot.fence) }
            .context("submit image upload")?;
        self.slots[index].pending = Some(Completion {
            ticket,
            texture: handle,
            final_chunk,
            submitted_at,
            completed_at: submitted_at,
        });
        self.textures[handle.0].submitted_bytes += bytes.len();
        self.next_ticket = next_ticket;
        Ok(Some(ticket))
    }

    pub fn poll_completed(&mut self) -> Result<Vec<Completion>> {
        let device = self.device().clone();
        let mut completed = Vec::new();
        for slot in &mut self.slots {
            if slot.pending.is_some() && unsafe { device.get_fence_status(slot.fence) }? {
                let mut event = slot.pending.take().unwrap();
                event.completed_at = Instant::now();
                completed.push(event);
            }
        }
        completed.sort_by_key(|event| event.ticket);
        Ok(completed)
    }

    /// Waits for all submitted chunks and returns their outstanding completion records.
    pub fn finish(&mut self) -> Result<Vec<Completion>> {
        let fences: Vec<_> = self
            .slots
            .iter()
            .filter(|slot| slot.pending.is_some())
            .map(|slot| slot.fence)
            .collect();
        if !fences.is_empty() {
            unsafe { self.device().wait_for_fences(&fences, true, u64::MAX) }
                .context("wait for image upload fences")?;
        }
        self.poll_completed()
    }

    /// Reads the entire top mip in its native format. Call after finish, outside timing.
    pub fn read_texture(&mut self, handle: TextureHandle) -> Result<Vec<u8>> {
        ensure!(
            self.slots.iter().all(|slot| slot.pending.is_none()),
            "finish uploads before readback"
        );
        let texture = self
            .textures
            .get(handle.0)
            .context("invalid texture handle")?;
        ensure!(
            texture.submitted_bytes == texture.info.byte_len,
            "texture upload is incomplete"
        );
        let output = self.host_buffer(texture.info.byte_len, vk::BufferUsageFlags::TRANSFER_DST)?;
        let slot = &self.slots[0];
        let device = self.device();
        // SAFETY: all prior submissions completed; the temporary mapped buffer
        // stays alive until this submission's fence signals. Coherent memory
        // requires no invalidate after fence completion.
        unsafe {
            device.reset_fences(&[slot.fence])?;
            device.reset_command_buffer(slot.command, vk::CommandBufferResetFlags::empty())?;
            device.begin_command_buffer(
                slot.command,
                &vk::CommandBufferBeginInfo::default()
                    .flags(vk::CommandBufferUsageFlags::ONE_TIME_SUBMIT),
            )?;
            transition(
                device,
                slot.command,
                texture.image,
                vk::ImageLayout::SHADER_READ_ONLY_OPTIMAL,
                vk::ImageLayout::TRANSFER_SRC_OPTIMAL,
                vk::AccessFlags::SHADER_READ,
                vk::AccessFlags::TRANSFER_READ,
                vk::PipelineStageFlags::ALL_COMMANDS,
                vk::PipelineStageFlags::TRANSFER,
            );
            let region = vk::BufferImageCopy::default()
                .image_subresource(image_layers())
                .image_extent(vk::Extent3D {
                    width: texture.info.width,
                    height: texture.info.height,
                    depth: 1,
                });
            device.cmd_copy_image_to_buffer(
                slot.command,
                texture.image,
                vk::ImageLayout::TRANSFER_SRC_OPTIMAL,
                output.buffer,
                &[region],
            );
            let host_barrier = vk::BufferMemoryBarrier::default()
                .src_access_mask(vk::AccessFlags::TRANSFER_WRITE)
                .dst_access_mask(vk::AccessFlags::HOST_READ)
                .src_queue_family_index(vk::QUEUE_FAMILY_IGNORED)
                .dst_queue_family_index(vk::QUEUE_FAMILY_IGNORED)
                .buffer(output.buffer)
                .offset(0)
                .size(output.size as u64);
            device.cmd_pipeline_barrier(
                slot.command,
                vk::PipelineStageFlags::TRANSFER,
                vk::PipelineStageFlags::HOST,
                vk::DependencyFlags::empty(),
                &[],
                &[host_barrier],
                &[],
            );
            transition(
                device,
                slot.command,
                texture.image,
                vk::ImageLayout::TRANSFER_SRC_OPTIMAL,
                vk::ImageLayout::SHADER_READ_ONLY_OPTIMAL,
                vk::AccessFlags::TRANSFER_READ,
                vk::AccessFlags::SHADER_READ,
                vk::PipelineStageFlags::TRANSFER,
                vk::PipelineStageFlags::ALL_COMMANDS,
            );
            device.end_command_buffer(slot.command)?;
            let commands = [slot.command];
            device.queue_submit(
                self.queue,
                &[vk::SubmitInfo::default().command_buffers(&commands)],
                slot.fence,
            )?;
            // On wait failure, keep the buffer alive until the device is idle
            // before returning its allocation to the driver.
            if let Err(error) = device.wait_for_fences(&[slot.fence], true, u64::MAX) {
                let _ = device.device_wait_idle();
                return Err(error.into());
            }
            Ok(std::slice::from_raw_parts(output.mapped, output.size).to_vec())
        }
    }
}

impl Drop for Uploader {
    fn drop(&mut self) {
        // SAFETY: exclusive access; no remaining references to owned resources.
        unsafe {
            let _ = self.device().device_wait_idle();
            self.slots.clear();
            self.textures.clear();
            if self.pool != vk::CommandPool::null() {
                self.device().destroy_command_pool(self.pool, None);
            }
        }
    }
}

fn image_layers() -> vk::ImageSubresourceLayers {
    vk::ImageSubresourceLayers::default()
        .aspect_mask(vk::ImageAspectFlags::COLOR)
        .mip_level(0)
        .base_array_layer(0)
        .layer_count(1)
}

// All images are one mip, one layer, and remain owned by the one graphics queue.
#[allow(clippy::too_many_arguments)]
unsafe fn transition(
    device: &ash::Device,
    command: vk::CommandBuffer,
    image: vk::Image,
    old: vk::ImageLayout,
    new: vk::ImageLayout,
    src_access: vk::AccessFlags,
    dst_access: vk::AccessFlags,
    src_stage: vk::PipelineStageFlags,
    dst_stage: vk::PipelineStageFlags,
) {
    let barrier = vk::ImageMemoryBarrier::default()
        .old_layout(old)
        .new_layout(new)
        .src_access_mask(src_access)
        .dst_access_mask(dst_access)
        .src_queue_family_index(vk::QUEUE_FAMILY_IGNORED)
        .dst_queue_family_index(vk::QUEUE_FAMILY_IGNORED)
        .image(image)
        .subresource_range(
            vk::ImageSubresourceRange::default()
                .aspect_mask(vk::ImageAspectFlags::COLOR)
                .base_mip_level(0)
                .level_count(1)
                .base_array_layer(0)
                .layer_count(1),
        );
    unsafe {
        device.cmd_pipeline_barrier(
            command,
            src_stage,
            dst_stage,
            vk::DependencyFlags::empty(),
            &[],
            &[],
            &[barrier],
        );
    }
}

fn texture_format(dxgi: u32) -> Result<(vk::Format, usize, u32)> {
    let flat = match dxgi {
        61 => Some((vk::Format::R8_UNORM, 1, 1)),
        49 => Some((vk::Format::R8G8_UNORM, 2, 1)),
        28 => Some((vk::Format::R8G8B8A8_UNORM, 4, 1)),
        29 => Some((vk::Format::R8G8B8A8_SRGB, 4, 1)),
        _ => None,
    };
    if let Some(format) = flat {
        return Ok(format);
    }
    let (format, bytes) = bc_format(dxgi)?;
    Ok((format, bytes, 4))
}

fn bc_format(dxgi: u32) -> Result<(vk::Format, usize)> {
    Ok(match dxgi {
        71 => (vk::Format::BC1_RGBA_UNORM_BLOCK, 8),
        72 => (vk::Format::BC1_RGBA_SRGB_BLOCK, 8),
        74 => (vk::Format::BC2_UNORM_BLOCK, 16),
        75 => (vk::Format::BC2_SRGB_BLOCK, 16),
        77 => (vk::Format::BC3_UNORM_BLOCK, 16),
        78 => (vk::Format::BC3_SRGB_BLOCK, 16),
        80 => (vk::Format::BC4_UNORM_BLOCK, 8),
        81 => (vk::Format::BC4_SNORM_BLOCK, 8),
        83 => (vk::Format::BC5_UNORM_BLOCK, 16),
        84 => (vk::Format::BC5_SNORM_BLOCK, 16),
        95 => (vk::Format::BC6H_UFLOAT_BLOCK, 16),
        96 => (vk::Format::BC6H_SFLOAT_BLOCK, 16),
        98 => (vk::Format::BC7_UNORM_BLOCK, 16),
        99 => (vk::Format::BC7_SRGB_BLOCK, 16),
        _ => bail!("DXGI {dxgi} is not a supported typed BC format"),
    })
}

fn texture_layout(
    width: u32,
    height: u32,
    block_bytes: usize,
    block_height: u32,
) -> Result<(usize, usize)> {
    ensure!(
        width > 0 && height > 0,
        "texture dimensions must be nonzero"
    );
    let row = (width as usize)
        .div_ceil(block_height as usize)
        .checked_mul(block_bytes)
        .context("texture row overflow")?;
    let size = row
        .checked_mul((height as usize).div_ceil(block_height as usize))
        .context("texture size overflow")?;
    Ok((row, size))
}

fn validate_chunk(
    info: &TextureInfo,
    submitted: usize,
    offset: usize,
    len: usize,
    capacity: usize,
) -> Result<()> {
    ensure!(
        offset == submitted,
        "texture chunks must be submitted sequentially"
    );
    ensure!(len > 0 && len <= capacity, "invalid staging chunk length");
    ensure!(
        offset.is_multiple_of(info.row_bytes) && len.is_multiple_of(info.row_bytes),
        "texture chunks must contain whole texel or block rows ({} bytes)",
        info.row_bytes
    );
    ensure!(
        offset
            .checked_add(len)
            .is_some_and(|end| end <= info.byte_len),
        "chunk exceeds top mip"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bc_layout_includes_partial_edge_blocks() {
        assert_eq!(texture_layout(7, 5, 16, 4).unwrap(), (32, 64));
        assert_eq!(
            texture_layout(4096, 4096, 16, 4).unwrap(),
            (16384, 16777216)
        );
        assert!(texture_layout(0, 1, 16, 4).is_err());
    }

    #[test]
    fn chunks_require_sequential_whole_block_rows_and_respect_top_mip() {
        let info = TextureInfo {
            width: 7,
            height: 5,
            dxgi: 98,
            block_height: 4,
            row_bytes: 32,
            byte_len: 64,
            allocation_bytes: 0,
        };
        assert!(validate_chunk(&info, 0, 0, 32, 262144).is_ok());
        assert!(validate_chunk(&info, 32, 32, 32, 262144).is_ok());
        assert!(validate_chunk(&info, 0, 32, 32, 262144).is_err());
        assert!(validate_chunk(&info, 0, 0, 31, 262144).is_err());
        assert!(validate_chunk(&info, 32, 32, 64, 262144).is_err());
        assert!(validate_chunk(&info, 0, 0, 64, 32).is_err());
    }

    #[test]
    fn typed_bc_formats_are_explicit() {
        assert_eq!(
            bc_format(71).unwrap(),
            (vk::Format::BC1_RGBA_UNORM_BLOCK, 8)
        );
        assert_eq!(bc_format(99).unwrap(), (vk::Format::BC7_SRGB_BLOCK, 16));
        assert!(bc_format(70).is_err());
        assert!(bc_format(28).is_err());
    }

    #[test]
    fn flat_texels_have_native_formats_and_single_pixel_rows() {
        for (dxgi, expected, bytes) in [
            (61, vk::Format::R8_UNORM, 1),
            (49, vk::Format::R8G8_UNORM, 2),
            (28, vk::Format::R8G8B8A8_UNORM, 4),
            (29, vk::Format::R8G8B8A8_SRGB, 4),
        ] {
            assert_eq!(texture_format(dxgi).unwrap(), (expected, bytes, 1));
            assert_eq!(
                texture_layout(7, 5, bytes, 1).unwrap(),
                (7 * bytes, 35 * bytes)
            );
            assert_eq!(
                texture_layout(4096, 2048, bytes, 1).unwrap(),
                (4096 * bytes, 4096 * 2048 * bytes)
            );
        }
        assert!(texture_format(27).is_err());
    }

    #[test]
    fn flat_rgba_chunks_cover_exactly_the_last_texel_row() {
        let info = TextureInfo {
            width: 7,
            height: 5,
            dxgi: 28,
            block_height: 1,
            row_bytes: 28,
            byte_len: 140,
            allocation_bytes: 0,
        };
        assert!(validate_chunk(&info, 0, 0, 112, 262144).is_ok());
        assert!(validate_chunk(&info, 112, 112, 28, 262144).is_ok());
        assert!(validate_chunk(&info, 112, 112, 56, 262144).is_err());
    }
}
