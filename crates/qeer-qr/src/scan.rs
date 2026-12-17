pub fn is_image(bytes: &[u8]) -> bool {
    image::guess_format(bytes).is_ok()
}

const MAX_ROUNDS: usize = 300;

fn blank(w: usize, h: usize, pixels: &mut [u8], bounds: &[rqrr::Point; 4], white: u8) {
    let xs = bounds.iter().map(|p| p.x);
    let ys = bounds.iter().map(|p| p.y);
    let (x0, x1) = (xs.clone().min().unwrap_or(0), xs.max().unwrap_or(0));
    let (y0, y1) = (ys.clone().min().unwrap_or(0), ys.max().unwrap_or(0));
    let pad = ((x1 - x0).max(y1 - y0) / 20).max(2);
    let clamp = |v: i32, max: usize| v.clamp(0, max as i32 - 1) as usize;
    let (x0, x1) = (clamp(x0 - pad, w), clamp(x1 + pad, w));
    let (y0, y1) = (clamp(y0 - pad, h), clamp(y1 + pad, h));
    for y in y0..=y1 {
        pixels[y * w + x0..=y * w + x1].fill(white);
    }
}

fn detect(w: usize, h: usize, pixels: &[u8]) -> Vec<Vec<u8>> {
    let mut work = pixels.to_vec();
    let mut found: Vec<Vec<u8>> = Vec::new();
    for _ in 0..MAX_ROUNDS {
        let mut prepared =
            rqrr::PreparedImage::prepare_from_greyscale(w, h, |x, y| work[y * w + x]);
        let mut decoded = Vec::new();
        for grid in prepared.detect_grids() {
            let mut out = Vec::new();
            if grid.decode_to(&mut out).is_ok() {
                decoded.push((grid.bounds, out));
            }
        }
        if decoded.is_empty() {
            break;
        }
        for (bounds, content) in decoded {
            blank(w, h, &mut work, &bounds, 255);
            if !found.contains(&content) {
                found.push(content);
            }
        }
    }
    found
}

pub fn decode_luma(w: usize, h: usize, pixels: &[u8]) -> Vec<Vec<u8>> {
    let found = detect(w, h, pixels);
    if !found.is_empty() {
        return found;
    }
    let inverted: Vec<u8> = pixels.iter().map(|v| 255 - v).collect();
    detect(w, h, &inverted)
}

pub fn decode_image(bytes: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    let img = image::load_from_memory(bytes)
        .map_err(|e| format!("cannot read image: {e}"))?
        .to_luma8();
    let (w, h) = (img.width() as usize, img.height() as usize);
    let pixels = img.into_raw();
    let mut found = decode_luma(w, h, &pixels);
    if found.is_empty() && w.max(h) > 2000 {
        let small = image::imageops::resize(
            &image::GrayImage::from_raw(w as u32, h as u32, pixels).expect("matching size"),
            (w / 2) as u32,
            (h / 2) as u32,
            image::imageops::FilterType::Triangle,
        );
        found = decode_luma(
            small.width() as usize,
            small.height() as usize,
            small.as_raw(),
        );
    }
    Ok(found)
}
