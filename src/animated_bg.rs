use iced::widget::canvas::{self, Cache, Canvas, Geometry, Path, Stroke};
use iced::{mouse, Color, Element, Length, Point, Rectangle, Renderer, Size, Theme};

/// Drawn behind the UI via `stack!`. Three layers stacked into one canvas:
///   1. Faint grid (static)
///   2. Falling red data particles with trails (animated)
///   3. Horizontal scan line sweeping top→bottom (animated)
pub struct AnimatedBg {
    cache: Cache,
    tick: u32,
    particles: Vec<Particle>,
}

#[derive(Clone, Copy, Debug)]
struct Particle {
    x: f32,         // 0..1 fraction of width
    y: f32,         // current pixel-ish y (we re-normalize each draw)
    speed: f32,     // pixels per tick
    intensity: f32, // 0..1 brightness
    seed: u32,
}

const PARTICLE_COUNT: usize = 28;

impl AnimatedBg {
    pub fn new() -> Self {
        Self {
            cache: Cache::new(),
            tick: 0,
            particles: init_particles(),
        }
    }

    pub fn tick(&mut self) {
        self.tick = self.tick.wrapping_add(1);
        // Reference height for particle motion. The actual canvas height may
        // differ but particles still drift visibly; on resize they re-align.
        let h_ref = 700.0_f32;
        for p in &mut self.particles {
            p.y += p.speed;
            if p.y > h_ref + 80.0 {
                // Recycle above the top with a fresh pseudo-random seed.
                let s = self.tick.wrapping_add(p.seed) as f32;
                p.y = -((s * 0.31).fract().abs()) * 200.0 - 20.0;
                p.x = (s * 0.137).fract().abs();
                p.speed = 0.6 + ((s * 0.071).fract().abs()) * 2.4;
                p.intensity = 0.25 + ((s * 0.211).fract().abs()) * 0.55;
            }
        }
        self.cache.clear();
    }

    pub fn view<Message: 'static>(&self) -> Element<'_, Message> {
        Canvas::new(BgProgram {
            tick: self.tick,
            cache: &self.cache,
            particles: &self.particles,
        })
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
    }
}

impl Default for AnimatedBg {
    fn default() -> Self {
        Self::new()
    }
}

fn init_particles() -> Vec<Particle> {
    (0..PARTICLE_COUNT)
        .map(|i| {
            let n = i as f32;
            Particle {
                x: (n * 0.1731 + 0.07).fract().abs(),
                y: (n * 23.71 + 13.0).fract().abs() * 700.0 - 100.0,
                speed: 0.6 + ((n * 0.3141).fract().abs()) * 2.4,
                intensity: 0.25 + ((n * 0.4191).fract().abs()) * 0.55,
                seed: i as u32 + 17,
            }
        })
        .collect()
}

struct BgProgram<'a> {
    tick: u32,
    cache: &'a Cache,
    particles: &'a [Particle],
}

impl<Message> canvas::Program<Message> for BgProgram<'_> {
    type State = ();

    fn draw(
        &self,
        _state: &Self::State,
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        _cursor: mouse::Cursor,
    ) -> Vec<Geometry> {
        let geometry = self.cache.draw(renderer, bounds.size(), |frame| {
            let size = frame.size();

            // ---- Solid black fill ----------------------------------------
            frame.fill_rectangle(
                Point::ORIGIN,
                size,
                Color::from_rgb(0.04, 0.01, 0.01),
            );

            // ---- Grid ----------------------------------------------------
            let grid_color = Color::from_rgba(0.85, 0.10, 0.13, 0.06);
            let grid_stroke = Stroke::default().with_color(grid_color).with_width(1.0);
            let grid_step = 40.0;

            let mut x = 0.0;
            while x < size.width {
                let line = Path::line(Point::new(x, 0.0), Point::new(x, size.height));
                frame.stroke(&line, grid_stroke.clone());
                x += grid_step;
            }
            let mut y = 0.0;
            while y < size.height {
                let line = Path::line(Point::new(0.0, y), Point::new(size.width, y));
                frame.stroke(&line, grid_stroke.clone());
                y += grid_step;
            }

            // ---- Falling data particles ---------------------------------
            // Each particle leaves a vertical trail of fading dots above it.
            for p in self.particles {
                let px = p.x * size.width;
                let py = p.y;
                if py < -80.0 || py > size.height + 80.0 {
                    continue;
                }

                let head_radius = 1.5 + p.intensity * 1.8;
                let trail_len = 40.0 + p.intensity * 70.0;
                let segments = 7;

                for i in 1..=segments {
                    let t = i as f32 / segments as f32;
                    let ty = py - t * trail_len;
                    if ty < -5.0 || ty > size.height + 5.0 {
                        continue;
                    }
                    let alpha = (1.0 - t) * p.intensity * 0.40;
                    let r = head_radius * (1.0 - t * 0.65);
                    let dot = Path::circle(Point::new(px, ty), r);
                    frame.fill(
                        &dot,
                        Color::from_rgba(1.0, 0.18, 0.22, alpha),
                    );
                }

                // Bright head dot
                if py > -2.0 && py < size.height + 2.0 {
                    let head = Path::circle(Point::new(px, py), head_radius);
                    frame.fill(
                        &head,
                        Color::from_rgba(1.0, 0.30, 0.34, p.intensity),
                    );
                }
            }

            // ---- Scan line -----------------------------------------------
            // 6-second sweep at 50ms ticks = 120 ticks per cycle.
            let cycle = 120.0;
            let phase = (self.tick as f32 % cycle) / cycle;
            let scan_y = phase * size.height;

            // Faint trailing band above the line for a "glow" feel.
            let band_height = 28.0_f32;
            frame.fill_rectangle(
                Point::new(0.0, (scan_y - band_height).max(0.0)),
                Size::new(size.width, band_height.min(scan_y)),
                Color::from_rgba(1.0, 0.20, 0.22, 0.06),
            );

            // The scan line itself.
            let scan_line =
                Path::line(Point::new(0.0, scan_y), Point::new(size.width, scan_y));
            frame.stroke(
                &scan_line,
                Stroke::default()
                    .with_color(Color::from_rgba(1.0, 0.20, 0.22, 0.65))
                    .with_width(1.5),
            );

            // Thinner secondary line just below for depth.
            let scan_line2 = Path::line(
                Point::new(0.0, scan_y + 2.0),
                Point::new(size.width, scan_y + 2.0),
            );
            frame.stroke(
                &scan_line2,
                Stroke::default()
                    .with_color(Color::from_rgba(1.0, 0.20, 0.22, 0.20))
                    .with_width(0.5),
            );
        });
        vec![geometry]
    }
}
