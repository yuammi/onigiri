//! Taskbar groups identify a profile. Artwork identifies its browser engine.
use cfm_domain::{models::EngineKind, BrandConfig};
use uuid::Uuid;

/// Use one stable AppUserModelID across launches and windows of a profile.
/// Never expose a user-supplied name, filesystem path or URL to the shell.
pub(super) fn profile_app_id(profile_id: Uuid) -> String {
    format!(
        "{}.Profile.{}",
        BrandConfig::embedded().app_id,
        profile_id.simple()
    )
}

pub(super) fn icon_frame(engine: EngineKind, pixels: u32) -> &'static [u8] {
    let ico: &[u8] = match engine {
        EngineKind::Chromium => include_bytes!("../../assets/chromium.ico"),
        EngineKind::Camoufox => include_bytes!("../../assets/camoufox.ico"),
    };
    // ICO directory entries contain sizes and offsets, not the resource IDs
    // expected by LookupIconIdFromDirectoryEx. Only parse our embedded assets.
    let count = u16::from_le_bytes([ico[4], ico[5]]) as usize;
    let entry = ico[6..6 + count * 16]
        .as_chunks::<16>()
        .0
        .iter()
        .min_by_key(|entry| {
            let size = if entry[0] == 0 {
                256
            } else {
                u32::from(entry[0])
            };
            (size.abs_diff(pixels), size < pixels)
        })
        .expect("embedded browser icon has frames");
    let len = u32::from_le_bytes(entry[8..12].try_into().unwrap()) as usize;
    let start = u32::from_le_bytes(entry[12..16].try_into().unwrap()) as usize;
    &ico[start..start + len]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn taskbar_group_is_stable_per_profile_and_distinct_from_the_manager() {
        let profile = Uuid::from_u128(1);
        let id = profile_app_id(profile);
        assert_eq!(profile_app_id(profile), id);
        assert_ne!(profile_app_id(Uuid::from_u128(2)), id);
        assert_ne!(id, BrandConfig::embedded().app_id);
        assert!(id.encode_utf16().count() <= 128);
        assert!(!id.contains(char::is_whitespace));
    }

    #[test]
    fn chromium_is_blue_and_firefox_is_orange_at_taskbar_sizes() {
        for engine in [EngineKind::Chromium, EngineKind::Camoufox] {
            assert!(icon_frame(engine, 256).starts_with(b"\x89PNG"));
            for size in [16, 20, 24, 32, 40, 48, 64] {
                let dib = icon_frame(engine, size);
                assert_eq!(u32::from_le_bytes(dib[4..8].try_into().unwrap()), size);
                assert_eq!(&dib[14..16], &32u16.to_le_bytes());
                let pixels = dib[40..40 + (size * size * 4) as usize].as_chunks::<4>().0;
                // A full-height silhouette with transparent corners. An opaque
                // rounded-square tile would hide the shape at taskbar sizes.
                let rows = pixels
                    .chunks_exact(size as usize)
                    .filter(|row| row.iter().any(|p| p[3] >= 128))
                    .count();
                let filled = pixels.iter().filter(|p| p[3] >= 128).count();
                assert!(rows * 10 >= size as usize * 9);
                assert!((55..=75).contains(&(100 * filled / pixels.len())));

                // Count saturated blue/orange pixels in the BGRA bitmap.
                let (mut blue, mut orange) = (0, 0);
                for p in pixels.iter().filter(|p| p[3] > 200) {
                    if p[0] > p[1] && p[0].saturating_sub(p[2]) > 50 {
                        blue += 1;
                    }
                    if p[2].saturating_sub(p[0]) > 50 {
                        orange += 1;
                    }
                }
                match engine {
                    EngineKind::Chromium => assert!(blue > orange && blue > 3),
                    EngineKind::Camoufox => assert!(orange > blue && orange > 3),
                }
            }
        }
    }
}
