//! Case-for-case conversions between `wgpu 30` types and `wasi:webgpu@0.3.0-rc.2`.
//!
//! Anything `wasi:webgpu` has no case for (native-only formats, ray tracing,
//! mesh shaders, binding arrays, ...) panics naming the value: there is no
//! error channel for it in wgpu's dispatch traits.

use zenith_sdk::wasi::webgpu::webgpu as w;

macro_rules! unsupported {
    ($($arg:tt)*) => {
        panic!("zenith-wgpu: {} is not supported by wasi:webgpu@0.3.0-rc.2", format_args!($($arg)*))
    };
}
pub(crate) use unsupported;

// ------------------------------------------------------------ texture format

macro_rules! formats {
    ($($wgpu:ident <=> $wit:ident),* $(,)?) => {
        /// Map a `wgpu` texture format to its `wasi:webgpu` case.
        ///
        /// Panics for formats `wasi:webgpu` has no case for (`R64Uint`, `NV12`,
        /// `P010`, ASTC HDR).
        pub fn wgpu_format_to_wit(f: wgpu::TextureFormat) -> w::GpuTextureFormat {
            use wgpu::TextureFormat as T;
            match f {
                $(T::$wgpu => w::GpuTextureFormat::$wit,)*
                T::Astc { block, channel } => astc_to_wit(block, channel),
                other => unsupported!("texture format {other:?}"),
            }
        }

        /// Map a `wasi:webgpu` texture format (e.g. from
        /// `gpu-bridge.surface-config.format`) to `wgpu`.
        pub fn wit_format_to_wgpu(f: w::GpuTextureFormat) -> wgpu::TextureFormat {
            use wgpu::TextureFormat as T;
            match f {
                $(w::GpuTextureFormat::$wit => T::$wgpu,)*
                astc => astc_from_wit(astc),
            }
        }
    };
}

formats! {
    R8Unorm <=> R8unorm, R8Snorm <=> R8snorm, R8Uint <=> R8uint, R8Sint <=> R8sint,
    R16Unorm <=> R16unorm, R16Snorm <=> R16snorm, R16Uint <=> R16uint, R16Sint <=> R16sint,
    R16Float <=> R16float,
    Rg8Unorm <=> Rg8unorm, Rg8Snorm <=> Rg8snorm, Rg8Uint <=> Rg8uint, Rg8Sint <=> Rg8sint,
    R32Uint <=> R32uint, R32Sint <=> R32sint, R32Float <=> R32float,
    Rg16Unorm <=> Rg16unorm, Rg16Snorm <=> Rg16snorm, Rg16Uint <=> Rg16uint,
    Rg16Sint <=> Rg16sint, Rg16Float <=> Rg16float,
    Rgba8Unorm <=> Rgba8unorm, Rgba8UnormSrgb <=> Rgba8unormSrgb, Rgba8Snorm <=> Rgba8snorm,
    Rgba8Uint <=> Rgba8uint, Rgba8Sint <=> Rgba8sint,
    Bgra8Unorm <=> Bgra8unorm, Bgra8UnormSrgb <=> Bgra8unormSrgb,
    Rgb9e5Ufloat <=> Rgb9e5ufloat, Rgb10a2Uint <=> Rgb10a2uint, Rgb10a2Unorm <=> Rgb10a2unorm,
    Rg11b10Ufloat <=> Rg11b10ufloat,
    Rg32Uint <=> Rg32uint, Rg32Sint <=> Rg32sint, Rg32Float <=> Rg32float,
    Rgba16Unorm <=> Rgba16unorm, Rgba16Snorm <=> Rgba16snorm, Rgba16Uint <=> Rgba16uint,
    Rgba16Sint <=> Rgba16sint, Rgba16Float <=> Rgba16float,
    Rgba32Uint <=> Rgba32uint, Rgba32Sint <=> Rgba32sint, Rgba32Float <=> Rgba32float,
    Stencil8 <=> Stencil8, Depth16Unorm <=> Depth16unorm, Depth24Plus <=> Depth24plus,
    Depth24PlusStencil8 <=> Depth24plusStencil8, Depth32Float <=> Depth32float,
    Depth32FloatStencil8 <=> Depth32floatStencil8,
    Bc1RgbaUnorm <=> Bc1RgbaUnorm, Bc1RgbaUnormSrgb <=> Bc1RgbaUnormSrgb,
    Bc2RgbaUnorm <=> Bc2RgbaUnorm, Bc2RgbaUnormSrgb <=> Bc2RgbaUnormSrgb,
    Bc3RgbaUnorm <=> Bc3RgbaUnorm, Bc3RgbaUnormSrgb <=> Bc3RgbaUnormSrgb,
    Bc4RUnorm <=> Bc4RUnorm, Bc4RSnorm <=> Bc4RSnorm, Bc5RgUnorm <=> Bc5RgUnorm,
    Bc5RgSnorm <=> Bc5RgSnorm, Bc6hRgbUfloat <=> Bc6hRgbUfloat, Bc6hRgbFloat <=> Bc6hRgbFloat,
    Bc7RgbaUnorm <=> Bc7RgbaUnorm, Bc7RgbaUnormSrgb <=> Bc7RgbaUnormSrgb,
    Etc2Rgb8Unorm <=> Etc2Rgb8unorm, Etc2Rgb8UnormSrgb <=> Etc2Rgb8unormSrgb,
    Etc2Rgb8A1Unorm <=> Etc2Rgb8a1unorm, Etc2Rgb8A1UnormSrgb <=> Etc2Rgb8a1unormSrgb,
    Etc2Rgba8Unorm <=> Etc2Rgba8unorm, Etc2Rgba8UnormSrgb <=> Etc2Rgba8unormSrgb,
    EacR11Unorm <=> EacR11unorm, EacR11Snorm <=> EacR11snorm,
    EacRg11Unorm <=> EacRg11unorm, EacRg11Snorm <=> EacRg11snorm,
}

macro_rules! astc {
    ($($block:ident: $unorm:ident, $srgb:ident;)*) => {
        fn astc_to_wit(block: wgpu::AstcBlock, channel: wgpu::AstcChannel) -> w::GpuTextureFormat {
            use wgpu::AstcChannel as C;
            match (block, channel) {
                $(
                    (wgpu::AstcBlock::$block, C::Unorm) => w::GpuTextureFormat::$unorm,
                    (wgpu::AstcBlock::$block, C::UnormSrgb) => w::GpuTextureFormat::$srgb,
                )*
                (block, channel) => unsupported!("ASTC {block:?} {channel:?}"),
            }
        }

        fn astc_from_wit(f: w::GpuTextureFormat) -> wgpu::TextureFormat {
            use wgpu::AstcChannel as C;
            let (block, channel) = match f {
                $(
                    w::GpuTextureFormat::$unorm => (wgpu::AstcBlock::$block, C::Unorm),
                    w::GpuTextureFormat::$srgb => (wgpu::AstcBlock::$block, C::UnormSrgb),
                )*
                _ => unreachable!("every non-ASTC wasi:webgpu format is mapped by `formats!`"),
            };
            wgpu::TextureFormat::Astc { block, channel }
        }
    };
}

astc! {
    B4x4: Astc4x4Unorm, Astc4x4UnormSrgb;
    B5x4: Astc5x4Unorm, Astc5x4UnormSrgb;
    B5x5: Astc5x5Unorm, Astc5x5UnormSrgb;
    B6x5: Astc6x5Unorm, Astc6x5UnormSrgb;
    B6x6: Astc6x6Unorm, Astc6x6UnormSrgb;
    B8x5: Astc8x5Unorm, Astc8x5UnormSrgb;
    B8x6: Astc8x6Unorm, Astc8x6UnormSrgb;
    B8x8: Astc8x8Unorm, Astc8x8UnormSrgb;
    B10x5: Astc10x5Unorm, Astc10x5UnormSrgb;
    B10x6: Astc10x6Unorm, Astc10x6UnormSrgb;
    B10x8: Astc10x8Unorm, Astc10x8UnormSrgb;
    B10x10: Astc10x10Unorm, Astc10x10UnormSrgb;
    B12x10: Astc12x10Unorm, Astc12x10UnormSrgb;
    B12x12: Astc12x12Unorm, Astc12x12UnormSrgb;
}

// ------------------------------------------------------------------- flags

macro_rules! flags {
    ($name:ident: $from:ty => $to:ty { $($a:ident => $b:ident),* $(,)? }) => {
        pub(crate) fn $name(f: $from) -> $to {
            let mut out = <$to>::empty();
            $(if f.contains(<$from>::$a) { out |= <$to>::$b; })*
            let known = <$from>::empty() $(| <$from>::$a)*;
            if !(f - known).is_empty() {
                unsupported!("{:?}", f - known);
            }
            out
        }
    };
}

flags!(buffer_usage: wgpu::BufferUsages => w::GpuBufferUsage {
    MAP_READ => MAP_READ, MAP_WRITE => MAP_WRITE, COPY_SRC => COPY_SRC, COPY_DST => COPY_DST,
    INDEX => INDEX, VERTEX => VERTEX, UNIFORM => UNIFORM, STORAGE => STORAGE,
    INDIRECT => INDIRECT, QUERY_RESOLVE => QUERY_RESOLVE,
});

flags!(texture_usage: wgpu::TextureUsages => w::GpuTextureUsage {
    COPY_SRC => COPY_SRC, COPY_DST => COPY_DST, TEXTURE_BINDING => TEXTURE_BINDING,
    STORAGE_BINDING => STORAGE_BINDING, RENDER_ATTACHMENT => RENDER_ATTACHMENT,
    TRANSIENT_ATTACHMENT => TRANSIENT_ATTACHMENT,
});

flags!(shader_stage: wgpu::ShaderStages => w::GpuShaderStage {
    VERTEX => VERTEX, FRAGMENT => FRAGMENT, COMPUTE => COMPUTE,
});

flags!(color_writes: wgpu::ColorWrites => w::GpuColorWrite {
    RED => RED, GREEN => GREEN, BLUE => BLUE, ALPHA => ALPHA,
});

// --------------------------------------------------------------- textures

pub(crate) fn extent(e: wgpu::Extent3d) -> w::GpuExtent3D {
    w::GpuExtent3D {
        width: e.width,
        height: Some(e.height),
        depth_or_array_layers: Some(e.depth_or_array_layers),
    }
}

pub(crate) fn origin(o: wgpu::Origin3d) -> w::GpuOrigin3D {
    w::GpuOrigin3D { x: Some(o.x), y: Some(o.y), z: Some(o.z) }
}

pub(crate) fn aspect(a: wgpu::TextureAspect) -> w::GpuTextureAspect {
    match a {
        wgpu::TextureAspect::All => w::GpuTextureAspect::All,
        wgpu::TextureAspect::StencilOnly => w::GpuTextureAspect::StencilOnly,
        wgpu::TextureAspect::DepthOnly => w::GpuTextureAspect::DepthOnly,
        other => unsupported!("texture aspect {other:?}"),
    }
}

pub(crate) fn texture_dimension(d: wgpu::TextureDimension) -> w::GpuTextureDimension {
    match d {
        wgpu::TextureDimension::D1 => w::GpuTextureDimension::D1,
        wgpu::TextureDimension::D2 => w::GpuTextureDimension::D2,
        wgpu::TextureDimension::D3 => w::GpuTextureDimension::D3,
    }
}

pub(crate) fn view_dimension(d: wgpu::TextureViewDimension) -> w::GpuTextureViewDimension {
    use wgpu::TextureViewDimension as D;
    match d {
        D::D1 => w::GpuTextureViewDimension::D1,
        D::D2 => w::GpuTextureViewDimension::D2,
        D::D2Array => w::GpuTextureViewDimension::D2Array,
        D::Cube => w::GpuTextureViewDimension::Cube,
        D::CubeArray => w::GpuTextureViewDimension::CubeArray,
        D::D3 => w::GpuTextureViewDimension::D3,
    }
}

pub(crate) fn texture_descriptor(d: &wgpu::TextureDescriptor<'_>) -> w::GpuTextureDescriptor {
    w::GpuTextureDescriptor {
        size: extent(d.size),
        mip_level_count: Some(d.mip_level_count),
        sample_count: Some(d.sample_count),
        dimension: Some(texture_dimension(d.dimension)),
        format: wgpu_format_to_wit(d.format),
        usage: texture_usage(d.usage),
        view_formats: (!d.view_formats.is_empty())
            .then(|| d.view_formats.iter().copied().map(wgpu_format_to_wit).collect()),
        texture_binding_view_dimension: None,
        label: label(d.label),
    }
}

pub(crate) fn texture_view_descriptor(
    d: &wgpu::TextureViewDescriptor<'_>,
) -> w::GpuTextureViewDescriptor {
    w::GpuTextureViewDescriptor {
        format: d.format.map(wgpu_format_to_wit),
        dimension: d.dimension.map(view_dimension),
        usage: d.usage.map(texture_usage),
        aspect: Some(aspect(d.aspect)),
        base_mip_level: Some(d.base_mip_level),
        mip_level_count: d.mip_level_count,
        base_array_layer: Some(d.base_array_layer),
        array_layer_count: d.array_layer_count,
        swizzle: None,
        label: label(d.label),
    }
}

pub(crate) fn texel_copy_buffer_layout(l: wgpu::TexelCopyBufferLayout) -> w::GpuTexelCopyBufferLayout {
    w::GpuTexelCopyBufferLayout {
        offset: Some(l.offset),
        bytes_per_row: l.bytes_per_row,
        rows_per_image: l.rows_per_image,
    }
}

// ----------------------------------------------------------------- sampler

pub(crate) fn address_mode(m: wgpu::AddressMode) -> w::GpuAddressMode {
    match m {
        wgpu::AddressMode::ClampToEdge => w::GpuAddressMode::ClampToEdge,
        wgpu::AddressMode::Repeat => w::GpuAddressMode::Repeat,
        wgpu::AddressMode::MirrorRepeat => w::GpuAddressMode::MirrorRepeat,
        other => unsupported!("address mode {other:?}"),
    }
}

pub(crate) fn filter_mode(m: wgpu::FilterMode) -> w::GpuFilterMode {
    match m {
        wgpu::FilterMode::Nearest => w::GpuFilterMode::Nearest,
        wgpu::FilterMode::Linear => w::GpuFilterMode::Linear,
    }
}

pub(crate) fn mipmap_filter_mode(m: wgpu::MipmapFilterMode) -> w::GpuMipmapFilterMode {
    match m {
        wgpu::MipmapFilterMode::Nearest => w::GpuMipmapFilterMode::Nearest,
        wgpu::MipmapFilterMode::Linear => w::GpuMipmapFilterMode::Linear,
    }
}

pub(crate) fn compare(c: wgpu::CompareFunction) -> w::GpuCompareFunction {
    use wgpu::CompareFunction as C;
    match c {
        C::Never => w::GpuCompareFunction::Never,
        C::Less => w::GpuCompareFunction::Less,
        C::Equal => w::GpuCompareFunction::Equal,
        C::LessEqual => w::GpuCompareFunction::LessEqual,
        C::Greater => w::GpuCompareFunction::Greater,
        C::NotEqual => w::GpuCompareFunction::NotEqual,
        C::GreaterEqual => w::GpuCompareFunction::GreaterEqual,
        C::Always => w::GpuCompareFunction::Always,
    }
}

pub(crate) fn sampler_descriptor(d: &wgpu::SamplerDescriptor<'_>) -> w::GpuSamplerDescriptor {
    if let Some(border) = d.border_color {
        unsupported!("sampler border color {border:?}");
    }
    w::GpuSamplerDescriptor {
        address_mode_u: Some(address_mode(d.address_mode_u)),
        address_mode_v: Some(address_mode(d.address_mode_v)),
        address_mode_w: Some(address_mode(d.address_mode_w)),
        mag_filter: Some(filter_mode(d.mag_filter)),
        min_filter: Some(filter_mode(d.min_filter)),
        mipmap_filter: Some(mipmap_filter_mode(d.mipmap_filter)),
        lod_min_clamp: Some(d.lod_min_clamp),
        lod_max_clamp: Some(d.lod_max_clamp),
        compare: d.compare.map(compare),
        max_anisotropy: Some(d.anisotropy_clamp),
        label: label(d.label),
    }
}

// ---------------------------------------------------------------- bindings

pub(crate) fn bind_group_layout_entry(e: &wgpu::BindGroupLayoutEntry) -> w::GpuBindGroupLayoutEntry {
    if let Some(count) = e.count {
        unsupported!("binding arrays (binding {} count {count})", e.binding);
    }
    let mut out = w::GpuBindGroupLayoutEntry {
        binding: e.binding,
        visibility: shader_stage(e.visibility),
        buffer: None,
        sampler: None,
        texture: None,
        storage_texture: None,
    };
    match e.ty {
        wgpu::BindingType::Buffer { ty, has_dynamic_offset, min_binding_size } => {
            out.buffer = Some(w::GpuBufferBindingLayout {
                type_: Some(match ty {
                    wgpu::BufferBindingType::Uniform => w::GpuBufferBindingType::Uniform,
                    wgpu::BufferBindingType::Storage { read_only: false } => {
                        w::GpuBufferBindingType::Storage
                    }
                    wgpu::BufferBindingType::Storage { read_only: true } => {
                        w::GpuBufferBindingType::ReadOnlyStorage
                    }
                }),
                has_dynamic_offset: Some(has_dynamic_offset),
                min_binding_size: min_binding_size.map(u64::from),
            });
        }
        wgpu::BindingType::Sampler(ty) => {
            out.sampler = Some(w::GpuSamplerBindingLayout {
                type_: Some(match ty {
                    wgpu::SamplerBindingType::Filtering => w::GpuSamplerBindingType::Filtering,
                    wgpu::SamplerBindingType::NonFiltering => {
                        w::GpuSamplerBindingType::NonFiltering
                    }
                    wgpu::SamplerBindingType::Comparison => w::GpuSamplerBindingType::Comparison,
                }),
            });
        }
        wgpu::BindingType::Texture { sample_type, view_dimension: vd, multisampled } => {
            out.texture = Some(w::GpuTextureBindingLayout {
                sample_type: Some(match sample_type {
                    wgpu::TextureSampleType::Float { filterable: true } => {
                        w::GpuTextureSampleType::Float
                    }
                    wgpu::TextureSampleType::Float { filterable: false } => {
                        w::GpuTextureSampleType::UnfilterableFloat
                    }
                    wgpu::TextureSampleType::Depth => w::GpuTextureSampleType::Depth,
                    wgpu::TextureSampleType::Sint => w::GpuTextureSampleType::Sint,
                    wgpu::TextureSampleType::Uint => w::GpuTextureSampleType::Uint,
                }),
                view_dimension: Some(view_dimension(vd)),
                multisampled: Some(multisampled),
            });
        }
        wgpu::BindingType::StorageTexture { access, format, view_dimension: vd } => {
            out.storage_texture = Some(w::GpuStorageTextureBindingLayout {
                access: Some(match access {
                    wgpu::StorageTextureAccess::WriteOnly => w::GpuStorageTextureAccess::WriteOnly,
                    wgpu::StorageTextureAccess::ReadOnly => w::GpuStorageTextureAccess::ReadOnly,
                    wgpu::StorageTextureAccess::ReadWrite => w::GpuStorageTextureAccess::ReadWrite,
                    other => unsupported!("storage texture access {other:?}"),
                }),
                format: wgpu_format_to_wit(format),
                view_dimension: Some(view_dimension(vd)),
            });
        }
        other => unsupported!("binding type {other:?}"),
    }
    out
}

// ---------------------------------------------------------------- pipeline

pub(crate) fn vertex_format(f: wgpu::VertexFormat) -> w::GpuVertexFormat {
    use w::GpuVertexFormat as W;
    use wgpu::VertexFormat as V;
    match f {
        V::Uint8 => W::Uint8, V::Uint8x2 => W::Uint8x2, V::Uint8x4 => W::Uint8x4,
        V::Sint8 => W::Sint8, V::Sint8x2 => W::Sint8x2, V::Sint8x4 => W::Sint8x4,
        V::Unorm8 => W::Unorm8, V::Unorm8x2 => W::Unorm8x2, V::Unorm8x4 => W::Unorm8x4,
        V::Snorm8 => W::Snorm8, V::Snorm8x2 => W::Snorm8x2, V::Snorm8x4 => W::Snorm8x4,
        V::Uint16 => W::Uint16, V::Uint16x2 => W::Uint16x2, V::Uint16x4 => W::Uint16x4,
        V::Sint16 => W::Sint16, V::Sint16x2 => W::Sint16x2, V::Sint16x4 => W::Sint16x4,
        V::Unorm16 => W::Unorm16, V::Unorm16x2 => W::Unorm16x2, V::Unorm16x4 => W::Unorm16x4,
        V::Snorm16 => W::Snorm16, V::Snorm16x2 => W::Snorm16x2, V::Snorm16x4 => W::Snorm16x4,
        V::Float16 => W::Float16, V::Float16x2 => W::Float16x2, V::Float16x4 => W::Float16x4,
        V::Float32 => W::Float32, V::Float32x2 => W::Float32x2, V::Float32x3 => W::Float32x3,
        V::Float32x4 => W::Float32x4,
        V::Uint32 => W::Uint32, V::Uint32x2 => W::Uint32x2, V::Uint32x3 => W::Uint32x3,
        V::Uint32x4 => W::Uint32x4,
        V::Sint32 => W::Sint32, V::Sint32x2 => W::Sint32x2, V::Sint32x3 => W::Sint32x3,
        V::Sint32x4 => W::Sint32x4,
        V::Unorm10_10_10_2 => W::Unorm1010102,
        V::Unorm8x4Bgra => W::Unorm8x4Bgra,
        other => unsupported!("vertex format {other:?}"),
    }
}

pub(crate) fn vertex_buffer_layout(l: &wgpu::VertexBufferLayout<'_>) -> w::GpuVertexBufferLayout {
    w::GpuVertexBufferLayout {
        array_stride: l.array_stride,
        step_mode: Some(match l.step_mode {
            wgpu::VertexStepMode::Vertex => w::GpuVertexStepMode::Vertex,
            wgpu::VertexStepMode::Instance => w::GpuVertexStepMode::Instance,
        }),
        attributes: l
            .attributes
            .iter()
            .map(|a| w::GpuVertexAttribute {
                format: vertex_format(a.format),
                offset: a.offset,
                shader_location: a.shader_location,
            })
            .collect(),
    }
}

pub(crate) fn index_format(f: wgpu::IndexFormat) -> w::GpuIndexFormat {
    match f {
        wgpu::IndexFormat::Uint16 => w::GpuIndexFormat::Uint16,
        wgpu::IndexFormat::Uint32 => w::GpuIndexFormat::Uint32,
    }
}

pub(crate) fn primitive_state(p: &wgpu::PrimitiveState) -> w::GpuPrimitiveState {
    use wgpu::PrimitiveTopology as P;
    if p.polygon_mode != wgpu::PolygonMode::Fill {
        unsupported!("polygon mode {:?}", p.polygon_mode);
    }
    if p.conservative {
        unsupported!("conservative rasterization");
    }
    w::GpuPrimitiveState {
        topology: Some(match p.topology {
            P::PointList => w::GpuPrimitiveTopology::PointList,
            P::LineList => w::GpuPrimitiveTopology::LineList,
            P::LineStrip => w::GpuPrimitiveTopology::LineStrip,
            P::TriangleList => w::GpuPrimitiveTopology::TriangleList,
            P::TriangleStrip => w::GpuPrimitiveTopology::TriangleStrip,
        }),
        strip_index_format: p.strip_index_format.map(index_format),
        front_face: Some(match p.front_face {
            wgpu::FrontFace::Ccw => w::GpuFrontFace::Ccw,
            wgpu::FrontFace::Cw => w::GpuFrontFace::Cw,
        }),
        cull_mode: Some(match p.cull_mode {
            None => w::GpuCullMode::None,
            Some(wgpu::Face::Front) => w::GpuCullMode::Front,
            Some(wgpu::Face::Back) => w::GpuCullMode::Back,
        }),
        unclipped_depth: Some(p.unclipped_depth),
    }
}

fn stencil_operation(o: wgpu::StencilOperation) -> w::GpuStencilOperation {
    use wgpu::StencilOperation as S;
    match o {
        S::Keep => w::GpuStencilOperation::Keep,
        S::Zero => w::GpuStencilOperation::Zero,
        S::Replace => w::GpuStencilOperation::Replace,
        S::Invert => w::GpuStencilOperation::Invert,
        S::IncrementClamp => w::GpuStencilOperation::IncrementClamp,
        S::DecrementClamp => w::GpuStencilOperation::DecrementClamp,
        S::IncrementWrap => w::GpuStencilOperation::IncrementWrap,
        S::DecrementWrap => w::GpuStencilOperation::DecrementWrap,
    }
}

fn stencil_face(f: &wgpu::StencilFaceState) -> w::GpuStencilFaceState {
    w::GpuStencilFaceState {
        compare: Some(compare(f.compare)),
        fail_op: Some(stencil_operation(f.fail_op)),
        depth_fail_op: Some(stencil_operation(f.depth_fail_op)),
        pass_op: Some(stencil_operation(f.pass_op)),
    }
}

pub(crate) fn depth_stencil_state(d: &wgpu::DepthStencilState) -> w::GpuDepthStencilState {
    w::GpuDepthStencilState {
        format: wgpu_format_to_wit(d.format),
        depth_write_enabled: d.depth_write_enabled,
        depth_compare: d.depth_compare.map(compare),
        stencil_front: Some(stencil_face(&d.stencil.front)),
        stencil_back: Some(stencil_face(&d.stencil.back)),
        stencil_read_mask: Some(d.stencil.read_mask),
        stencil_write_mask: Some(d.stencil.write_mask),
        depth_bias: Some(d.bias.constant),
        depth_bias_slope_scale: Some(d.bias.slope_scale),
        depth_bias_clamp: Some(d.bias.clamp),
    }
}

pub(crate) fn multisample_state(m: &wgpu::MultisampleState) -> w::GpuMultisampleState {
    w::GpuMultisampleState {
        count: Some(m.count),
        // WebGPU's sample mask is 32 bits wide; wgpu's is 64.
        mask: Some(m.mask as u32),
        alpha_to_coverage_enabled: Some(m.alpha_to_coverage_enabled),
    }
}

fn blend_factor(f: wgpu::BlendFactor) -> w::GpuBlendFactor {
    use wgpu::BlendFactor as B;
    match f {
        B::Zero => w::GpuBlendFactor::Zero,
        B::One => w::GpuBlendFactor::One,
        B::Src => w::GpuBlendFactor::Src,
        B::OneMinusSrc => w::GpuBlendFactor::OneMinusSrc,
        B::SrcAlpha => w::GpuBlendFactor::SrcAlpha,
        B::OneMinusSrcAlpha => w::GpuBlendFactor::OneMinusSrcAlpha,
        B::Dst => w::GpuBlendFactor::Dst,
        B::OneMinusDst => w::GpuBlendFactor::OneMinusDst,
        B::DstAlpha => w::GpuBlendFactor::DstAlpha,
        B::OneMinusDstAlpha => w::GpuBlendFactor::OneMinusDstAlpha,
        B::SrcAlphaSaturated => w::GpuBlendFactor::SrcAlphaSaturated,
        B::Constant => w::GpuBlendFactor::Constant,
        B::OneMinusConstant => w::GpuBlendFactor::OneMinusConstant,
        B::Src1 => w::GpuBlendFactor::Src1,
        B::OneMinusSrc1 => w::GpuBlendFactor::OneMinusSrc1,
        B::Src1Alpha => w::GpuBlendFactor::Src1Alpha,
        B::OneMinusSrc1Alpha => w::GpuBlendFactor::OneMinusSrc1Alpha,
    }
}

fn blend_component(c: &wgpu::BlendComponent) -> w::GpuBlendComponent {
    use wgpu::BlendOperation as O;
    w::GpuBlendComponent {
        operation: Some(match c.operation {
            O::Add => w::GpuBlendOperation::Add,
            O::Subtract => w::GpuBlendOperation::Subtract,
            O::ReverseSubtract => w::GpuBlendOperation::ReverseSubtract,
            O::Min => w::GpuBlendOperation::Min,
            O::Max => w::GpuBlendOperation::Max,
        }),
        src_factor: Some(blend_factor(c.src_factor)),
        dst_factor: Some(blend_factor(c.dst_factor)),
    }
}

pub(crate) fn color_target_state(t: &wgpu::ColorTargetState) -> w::GpuColorTargetState {
    w::GpuColorTargetState {
        format: wgpu_format_to_wit(t.format),
        blend: t.blend.map(|b| w::GpuBlendState {
            color: blend_component(&b.color),
            alpha: blend_component(&b.alpha),
        }),
        write_mask: Some(color_writes(t.write_mask)),
    }
}

pub(crate) fn constants(c: &[(&str, f64)]) -> Option<w::RecordGpuPipelineConstantValue> {
    if c.is_empty() {
        return None;
    }
    let record = w::RecordGpuPipelineConstantValue::new();
    for (key, value) in c {
        record.add(key, *value);
    }
    Some(record)
}

// ------------------------------------------------------------ render pass

pub(crate) fn color(c: wgpu::Color) -> w::GpuColor {
    w::GpuColor { r: c.r, g: c.g, b: c.b, a: c.a }
}

/// `(load-op, clear-value)`; wgpu's `DontCare` loads nothing defined, which
/// WebGPU expresses as a clear (as wgpu's own WebGPU backend does).
pub(crate) fn load_op<V: Copy>(op: wgpu::LoadOp<V>, default: V) -> (w::GpuLoadOp, V) {
    match op {
        wgpu::LoadOp::Load => (w::GpuLoadOp::Load, default),
        wgpu::LoadOp::Clear(v) => (w::GpuLoadOp::Clear, v),
        wgpu::LoadOp::DontCare(_) => (w::GpuLoadOp::Clear, default),
    }
}

pub(crate) fn store_op(op: wgpu::StoreOp) -> w::GpuStoreOp {
    match op {
        wgpu::StoreOp::Store => w::GpuStoreOp::Store,
        wgpu::StoreOp::Discard => w::GpuStoreOp::Discard,
    }
}

pub(crate) fn label(l: Option<&str>) -> Option<String> {
    l.map(str::to_owned)
}

// ---------------------------------------------------------------- features

/// `(GPUFeatureName, wgpu feature)` pairs `gpu-supported-features.has` is asked about.
pub(crate) const FEATURES: &[(&str, wgpu::Features)] = &[
    ("depth-clip-control", wgpu::Features::DEPTH_CLIP_CONTROL),
    ("depth32float-stencil8", wgpu::Features::DEPTH32FLOAT_STENCIL8),
    ("texture-compression-bc", wgpu::Features::TEXTURE_COMPRESSION_BC),
    ("texture-compression-bc-sliced-3d", wgpu::Features::TEXTURE_COMPRESSION_BC_SLICED_3D),
    ("texture-compression-etc2", wgpu::Features::TEXTURE_COMPRESSION_ETC2),
    ("texture-compression-astc", wgpu::Features::TEXTURE_COMPRESSION_ASTC),
    ("texture-compression-astc-sliced-3d", wgpu::Features::TEXTURE_COMPRESSION_ASTC_SLICED_3D),
    ("timestamp-query", wgpu::Features::TIMESTAMP_QUERY),
    ("indirect-first-instance", wgpu::Features::INDIRECT_FIRST_INSTANCE),
    ("shader-f16", wgpu::Features::SHADER_F16),
    ("rg11b10ufloat-renderable", wgpu::Features::RG11B10UFLOAT_RENDERABLE),
    ("bgra8unorm-storage", wgpu::Features::BGRA8UNORM_STORAGE),
    ("float32-filterable", wgpu::Features::FLOAT32_FILTERABLE),
    ("float32-blendable", wgpu::Features::FLOAT32_BLENDABLE),
    ("clip-distances", wgpu::Features::CLIP_DISTANCES),
    ("dual-source-blending", wgpu::Features::DUAL_SOURCE_BLENDING),
    ("subgroups", wgpu::Features::SUBGROUP),
    ("primitive-index", wgpu::Features::PRIMITIVE_INDEX),
];

pub(crate) fn limits(l: &w::GpuSupportedLimits) -> wgpu::Limits {
    wgpu::Limits {
        max_texture_dimension_1d: l.max_texture_dimension1_d(),
        max_texture_dimension_2d: l.max_texture_dimension2_d(),
        max_texture_dimension_3d: l.max_texture_dimension3_d(),
        max_texture_array_layers: l.max_texture_array_layers(),
        max_bind_groups: l.max_bind_groups(),
        max_bind_groups_plus_vertex_buffers: l.max_bind_groups_plus_vertex_buffers(),
        max_bindings_per_bind_group: l.max_bindings_per_bind_group(),
        max_dynamic_uniform_buffers_per_pipeline_layout: l
            .max_dynamic_uniform_buffers_per_pipeline_layout(),
        max_dynamic_storage_buffers_per_pipeline_layout: l
            .max_dynamic_storage_buffers_per_pipeline_layout(),
        max_sampled_textures_per_shader_stage: l.max_sampled_textures_per_shader_stage(),
        max_samplers_per_shader_stage: l.max_samplers_per_shader_stage(),
        max_storage_buffers_per_shader_stage: l.max_storage_buffers_per_shader_stage(),
        max_storage_textures_per_shader_stage: l.max_storage_textures_per_shader_stage(),
        max_uniform_buffers_per_shader_stage: l.max_uniform_buffers_per_shader_stage(),
        max_uniform_buffer_binding_size: l.max_uniform_buffer_binding_size(),
        max_storage_buffer_binding_size: l.max_storage_buffer_binding_size(),
        max_vertex_buffers: l.max_vertex_buffers(),
        max_buffer_size: l.max_buffer_size(),
        max_vertex_attributes: l.max_vertex_attributes(),
        max_vertex_buffer_array_stride: l.max_vertex_buffer_array_stride(),
        max_inter_stage_shader_variables: l.max_inter_stage_shader_variables(),
        min_uniform_buffer_offset_alignment: l.min_uniform_buffer_offset_alignment(),
        min_storage_buffer_offset_alignment: l.min_storage_buffer_offset_alignment(),
        max_color_attachments: l.max_color_attachments(),
        max_color_attachment_bytes_per_sample: l.max_color_attachment_bytes_per_sample(),
        max_compute_workgroup_storage_size: l.max_compute_workgroup_storage_size(),
        max_compute_invocations_per_workgroup: l.max_compute_invocations_per_workgroup(),
        max_compute_workgroup_size_x: l.max_compute_workgroup_size_x(),
        max_compute_workgroup_size_y: l.max_compute_workgroup_size_y(),
        max_compute_workgroup_size_z: l.max_compute_workgroup_size_z(),
        max_compute_workgroups_per_dimension: l.max_compute_workgroups_per_dimension(),
        max_immediate_size: l.max_immediate_size(),
        ..wgpu::Limits::downlevel_defaults()
    }
}
