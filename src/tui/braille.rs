//! Braille waveform renderer for the dashboard.
//!
//! Each terminal cell holds a 2×4 dot matrix (U+2800–U+28FF), so a 4-row
//! strip has 16 vertical pixels and the rate chart looks like a real
//! oscilloscope instead of blocky bars. Self-contained, no extra crate: the
//! renderer only needs the terminal colours the dashboard already has.
//!
//! The chart is plain data in, coloured [`Line`]s out, so it can be unit-tested
//! without a terminal (`--dump`-style).

use ftui_render::cell::PackedRgba;
use ftui_style::Style;
use ftui_text::{Line, Span};

/// One cell's owner id: 0 = empty, 1..=254 = series colour index,
/// 255 = grid guide line.
const GRID_OWNER: u8 = 255;

/// A braille cell grid with per-series ownership (for colouring).
pub struct BrailleChart {
    cols: usize,
    rows: usize,
    /// 8-dot bitmask per cell (row-major).
    dots: Vec<u8>,
    /// Owner id per cell: which series painted this cell last.
    owners: Vec<u8>,
}

impl BrailleChart {
    /// Create an empty chart of `cols × rows` terminal cells.
    pub fn new(cols: usize, rows: usize) -> Self {
        Self {
            cols,
            rows,
            dots: vec![0; cols * rows],
            owners: vec![0; cols * rows],
        }
    }

    /// Pixel dimensions of the dot grid.
    fn pixels(&self) -> (i32, i32) {
        ((self.cols * 2) as i32, (self.rows * 4) as i32)
    }

    /// Light a single dot in pixel space (clamped to the grid).
    fn set_dot(&mut self, x: i32, y: i32, owner: u8) {
        let (pw, ph) = self.pixels();
        if x < 0 || y < 0 || x >= pw || y >= ph {
            return;
        }
        let cx = x as usize / 2;
        let cy = y as usize / 4;
        let dx = (x as usize) % 2;
        let dy = (y as usize) % 4;
        let bit = match (dx, dy) {
            (0, 0) => 0x01,
            (0, 1) => 0x02,
            (0, 2) => 0x04,
            (0, 3) => 0x40,
            (1, 0) => 0x08,
            (1, 1) => 0x10,
            (1, 2) => 0x20,
            (1, 3) => 0x80,
            _ => return,
        };
        let idx = cy * self.cols + cx;
        self.dots[idx] |= bit;
        // Later series win the cell colour; grid only paints untouched cells.
        if self.owners[idx] == 0 || owner != 0 {
            self.owners[idx] = owner;
        }
    }

    /// Draw a dotted vertical marker at horizontal `fraction` (0 = left, 1 = right).
    ///
    /// Used to mark seconds with alerts on the shared timeline without hiding
    /// the waveform: one dot every four pixels.
    pub fn vline(&mut self, fraction: f64, owner: u8) {
        let (pw, ph) = self.pixels();
        if pw <= 0 || ph <= 0 {
            return;
        }
        let x = ((fraction.clamp(0.0, 1.0) * (pw - 1) as f64).round()) as i32;
        let mut y = ph - 1;
        while y >= 0 {
            self.set_dot(x, y, owner);
            y -= 4;
        }
    }

    /// Draw a dotted horizontal guide at `fraction` (0 = bottom, 1 = top).
    pub fn hgrid(&mut self, fraction: f64) {
        let (pw, ph) = self.pixels();
        let y = (((1.0 - fraction.clamp(0.0, 1.0)) * (ph - 1) as f64).round()) as i32;
        for x in (0..pw).step_by(4) {
            self.set_dot(x, y, GRID_OWNER);
        }
    }

    /// Plot a series of `(index, value)` points as a braille polyline.
    ///
    /// `x_max` / `y_max` set the scale (values are clamped into `0..=y_max`).
    /// `owner` selects the colour slot passed to [`Self::render_lines`].
    pub fn plot(&mut self, points: &[(f64, f64)], x_max: f64, y_max: f64, owner: u8) {
        let (pw, ph) = self.pixels();
        if points.is_empty() || pw <= 0 || ph <= 0 || x_max <= 0.0 || y_max <= 0.0 {
            return;
        }
        let map = |x: f64, y: f64| -> (i32, i32) {
            let px = ((x.clamp(0.0, x_max) / x_max) * (pw - 1) as f64).round() as i32;
            let py = ((1.0 - (y.clamp(0.0, y_max) / y_max)) * (ph - 1) as f64).round() as i32;
            (px, py)
        };
        let mut prev: Option<(i32, i32)> = None;
        for &(x, y) in points {
            let p = map(x, y);
            match prev {
                Some(q) => self.line(q.0, q.1, p.0, p.1, owner),
                None => self.set_dot(p.0, p.1, owner),
            }
            prev = Some(p);
        }
    }

    /// Bresenham line between two dots.
    fn line(&mut self, x0: i32, y0: i32, x1: i32, y1: i32, owner: u8) {
        let (mut x0, mut y0) = (x0, y0);
        let dx = (x1 - x0).abs();
        let sx = if x0 < x1 { 1 } else { -1 };
        let dy = -(y1 - y0).abs();
        let sy = if y0 < y1 { 1 } else { -1 };
        let mut err = dx + dy;
        loop {
            self.set_dot(x0, y0, owner);
            if x0 == x1 && y0 == y1 {
                break;
            }
            let e2 = 2 * err;
            if e2 >= dy {
                err += dy;
                x0 += sx;
            }
            if e2 <= dx {
                err += dx;
                y0 += sy;
            }
        }
    }

    /// Render the chart into styled lines.
    ///
    /// `colors[0]` is unused, `colors[n]` is the colour for owner `n`;
    /// `grid` paints the guide lines and `empty` is the cell background.
    pub fn render_lines(
        &self,
        colors: &[PackedRgba],
        grid: PackedRgba,
        empty: PackedRgba,
    ) -> Vec<Line<'static>> {
        // Gradient: older history on the left fades toward the fill colour and
        // the newest samples on the right stay at full brightness.
        let base = if empty.a() > 0 {
            empty
        } else {
            PackedRgba::BLACK
        };
        let blend = |c: PackedRgba, t: f64| -> PackedRgba {
            let lerp = |a: u8, b: u8| -> u8 {
                (a as f64 + (b as f64 - a as f64) * t)
                    .round()
                    .clamp(0.0, 255.0) as u8
            };
            PackedRgba::rgba(
                lerp(base.r(), c.r()),
                lerp(base.g(), c.g()),
                lerp(base.b(), c.b()),
                255,
            )
        };
        let mut out = Vec::with_capacity(self.rows);
        for row in 0..self.rows {
            // Group adjacent cells with the same colour into one span.
            let mut spans: Vec<Span<'static>> = Vec::new();
            let mut run = String::new();
            let mut run_color: Option<PackedRgba> = None;
            let flush = |spans: &mut Vec<Span<'static>>,
                         run: &mut String,
                         color: &mut Option<PackedRgba>| {
                if run.is_empty() {
                    return;
                }
                let style = match *color {
                    Some(c) => Style::new().fg(c),
                    None => Style::new().fg(empty),
                };
                spans.push(Span::styled(std::mem::take(run), style));
                *color = None;
            };
            for col in 0..self.cols {
                let idx = row * self.cols + col;
                let bits = self.dots[idx];
                let ch = char::from_u32(0x2800 + bits as u32).unwrap_or(' ');
                let owner = self.owners[idx];
                let color = if bits == 0 {
                    None
                } else if owner == GRID_OWNER {
                    Some(grid)
                } else {
                    let fraction = if self.cols > 1 {
                        col as f64 / (self.cols - 1) as f64
                    } else {
                        1.0
                    };
                    colors
                        .get(owner as usize)
                        .copied()
                        .map(|c| blend(c, 0.35 + 0.65 * fraction))
                };
                if color != run_color && !run.is_empty() {
                    flush(&mut spans, &mut run, &mut run_color);
                }
                run.push(ch);
                run_color = color;
            }
            flush(&mut spans, &mut run, &mut run_color);
            out.push(Line::from_spans(spans));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn braille_chart_plots_dots_and_guides() {
        let mut chart = BrailleChart::new(20, 4);
        chart.hgrid(0.5);
        chart.plot(&[(0.0, 10.0), (10.0, 10.0), (20.0, 90.0)], 20.0, 100.0, 1);
        let colors = [
            PackedRgba::rgb(0, 0, 0),
            PackedRgba::rgb(80, 200, 120),
            PackedRgba::rgb(100, 210, 245),
        ];
        let lines = chart.render_lines(
            &colors,
            PackedRgba::rgb(41, 46, 66),
            PackedRgba::rgb(26, 27, 38),
        );
        assert_eq!(lines.len(), 4);
        let text: String = lines
            .iter()
            .flat_map(|l| l.spans().iter().map(|s| s.content.as_ref()))
            .collect();
        assert!(
            text.chars().any(|c| ('\u{2800}'..='\u{28FF}').contains(&c)),
            "chart should contain braille glyphs: {text:?}"
        );
        // Row 0 is the top: the rising line must touch it.
        assert!(text.chars().take(20).any(|c| c != ' ' && c != '\u{2800}'));
    }

    #[test]
    fn empty_chart_renders_blank_lines() {
        let chart = BrailleChart::new(8, 2);
        let lines = chart.render_lines(
            &[PackedRgba::rgb(0, 0, 0)],
            PackedRgba::rgb(41, 46, 66),
            PackedRgba::rgb(26, 27, 38),
        );
        assert_eq!(lines.len(), 2);
        let text: String = lines
            .iter()
            .flat_map(|l| l.spans().iter().map(|s| s.content.as_ref()))
            .collect();
        assert!(text.chars().all(|c| c == ' ' || c == '\u{2800}'));
    }
}
