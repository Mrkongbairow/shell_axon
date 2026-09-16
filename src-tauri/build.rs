use std::env;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

fn write_deterministic_ico(path: &Path) {
    // Generate a valid 32x32 RGBA ICO file deterministically without external dependencies.
    let mut data = Vec::with_capacity(4286);

    // 1. ICO Header (6 bytes)
    data.extend_from_slice(&[0x00, 0x00]); // Reserved (0)
    data.extend_from_slice(&[0x01, 0x00]); // Type: 1 = ICO
    data.extend_from_slice(&[0x01, 0x00]); // Number of images: 1

    // 2. Icon Directory Entry (16 bytes)
    let width: u8 = 32;
    let height: u8 = 32;
    let color_count: u8 = 0; // 0 for >= 8bpp
    let reserved: u8 = 0;
    let planes: u16 = 1;
    let bit_count: u16 = 32;
    let image_size: u32 = 40 + 32 * 32 * 4 + 32 * 4; // 40 header + 4096 pixels + 128 mask = 4264
    let image_offset: u32 = 22; // 6 header + 16 entry

    data.push(width);
    data.push(height);
    data.push(color_count);
    data.push(reserved);
    data.extend_from_slice(&planes.to_le_bytes());
    data.extend_from_slice(&bit_count.to_le_bytes());
    data.extend_from_slice(&image_size.to_le_bytes());
    data.extend_from_slice(&image_offset.to_le_bytes());

    // 3. BITMAPINFOHEADER (40 bytes)
    let bi_size: u32 = 40;
    let bi_width: i32 = 32;
    let bi_height: i32 = 64; // In ICO BMP, height is 2 * image height (image + mask)
    let bi_planes: u16 = 1;
    let bi_bit_count: u16 = 32;
    let bi_compression: u32 = 0; // BI_RGB
    let bi_size_image: u32 = 32 * 32 * 4 + 32 * 4; // 4224
    let bi_xpels: i32 = 0;
    let bi_ypels: i32 = 0;
    let bi_clr_used: u32 = 0;
    let bi_clr_important: u32 = 0;

    data.extend_from_slice(&bi_size.to_le_bytes());
    data.extend_from_slice(&bi_width.to_le_bytes());
    data.extend_from_slice(&bi_height.to_le_bytes());
    data.extend_from_slice(&bi_planes.to_le_bytes());
    data.extend_from_slice(&bi_bit_count.to_le_bytes());
    data.extend_from_slice(&bi_compression.to_le_bytes());
    data.extend_from_slice(&bi_size_image.to_le_bytes());
    data.extend_from_slice(&bi_xpels.to_le_bytes());
    data.extend_from_slice(&bi_ypels.to_le_bytes());
    data.extend_from_slice(&bi_clr_used.to_le_bytes());
    data.extend_from_slice(&bi_clr_important.to_le_bytes());

    // 4. Pixel data: 32x32, bottom-up row order (y = 0 is bottom, y = 31 is top)
    // BGRA format (4 bytes per pixel: B, G, R, A)
    // Original Shellaxon mark: shield border and chevron prompt
    for y in 0..32 {
        for x in 0..32 {
            let is_border = x == 0 || x == 31 || y == 0 || y == 31;
            let is_center_mark = (8..=23).contains(&x)
                && (8..=23).contains(&y)
                && (x == y || x + y == 31 || x == 15 || x == 16);

            if is_border {
                // Purple border #8b5cf6 (B: 0xf6, G: 0x5c, R: 0x8b, A: 0xff)
                data.extend_from_slice(&[0xf6, 0x5c, 0x8b, 0xff]);
            } else if is_center_mark {
                // Teal accent #14b8a6 (B: 0xa6, G: 0xb8, R: 0x14, A: 0xff)
                data.extend_from_slice(&[0xa6, 0xb8, 0x14, 0xff]);
            } else {
                // Dark slate background #0b0f17 (B: 0x17, G: 0x0f, R: 0x0b, A: 0xff)
                data.extend_from_slice(&[0x17, 0x0f, 0x0b, 0xff]);
            }
        }
    }

    // 5. AND mask: 1 bit per pixel, 32 pixels wide = 4 bytes per row, 32 rows = 128 bytes
    // 0 = opaque, 1 = transparent. Alpha channel in 32bpp handles transparency.
    data.extend(std::iter::repeat_n(0u8, 128));

    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let mut file = File::create(path).expect("failed to create icon file");
    file.write_all(&data).expect("failed to write icon file");
}

fn main() {
    let out_dir = env::var("OUT_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("."));
    let ico_path = out_dir.join("icon.ico");
    write_deterministic_ico(&ico_path);

    // Also write to icons/icon.ico relative to crate root if possible
    let local_ico = Path::new("icons/icon.ico");
    write_deterministic_ico(local_ico);

    let windows = tauri_build::WindowsAttributes::new().window_icon_path(&ico_path);
    let attrs = tauri_build::Attributes::new().windows_attributes(windows);
    tauri_build::try_build(attrs).expect("failed to run tauri-build");
}
