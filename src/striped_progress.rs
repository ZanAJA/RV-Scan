//! Animated barber-pole progress bar. Diagonal red/dark stripes that scroll
//! horizontally while the bar fills to a target ratio.

use iced::widget::canvas::{self, Cache, Canvas, Geometry, Path, Stroke};
use iced::{mouse, Color, Element, Length, Point, Rectangle, Renderer, Theme};

pub struct StripedProgress {
    cache: Cache,
    /// 0.0..=1.0 — how full the bar is.
    ratio: f32,
    /// Animation phase, 0.0..=1.0, drives stripe scrolling.
    phase: f32,
}

impl StripedProgress {
    pub fn new(ratio: f32, phase: f32) -> Self {
        Self {
            cache: Cache::new(),
            ratio: ratio.clamp(0.0, 1.0),
            phase: phase.fract(),
        }
    }

    pub fn view<'a, Message: 'a>(self, height: f32) -> Element<'a, Message> {
        Canvas::new(BarProgram {
            ratio: self.ratio,
            phase: self.phase,
            cache: self.cache,
        })
        .width(Length::Fill)
        .height(Length::Fixed(height))
        .into()
    }
}

struct BarProgram {
    ratio: f32,
    phase: f32,
    cache: Cache,
}

impl<Message> canvas::Program<Message> for BarProgram {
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
            let radius = (size.height / 2.0).min(6.0);

            // ---- Background track ---------------------------------------
            // Dark inset rounded rectangle.
            let track = Path::new(|p| {
                rounded_rect(p, 0.0, 0.0, size.width, size.height, radius);
            });
            frame.fill(&track, Color::from_rgb(0.10, 0.02, 0.02));

            // Subtle border around the track.
            frame.stroke(
                &track,
                Stroke::default()
                    .with_color(Color::from_rgba(0.72, 0.10, 0.13, 0.6))
                    .with_width(1.0),
            );

            // ---- Filled portion -----------------------------------------
            let fill_w = size.width * self.ratio;
            if fill_w <= 1.0 {
                return;
            }

            // Clip the diagonal-stripe drawing to the filled rectangle so
            // stripes don't bleed past the leading edge.
            frame.with_save(|f| {
                let clip = Path::new(|p| {
                    rounded_rect(p, 0.0, 0.0, fill_w, size.height, radius);
                });
                // Solid red base behind the stripes.
                f.fill(&clip, Color::from_rgb(0.55, 0.06, 0.08));

                // Diagonal stripes. We draw thick parallel lines at 45° that
                // slide horizontally based on `phase`. Stripe pitch is the
                // distance between two stripe centers.
                let stripe_pitch = 18.0_f32;
                let stripe_width = 9.0_f32;
                let scroll = self.phase * stripe_pitch;

                // Diagonal lines at 45° span over a longer distance than the
                // bar width because the slope shifts them. We sweep an x
                // origin from -height to width+height to ensure full coverage.
                let mut x = -size.height - stripe_pitch + scroll;
                while x < size.width + size.height {
                    let stripe = Path::new(|p| {
                        // Parallelogram aligned to 45°: top-left, top-right,
                        // bottom-right, bottom-left.
                        p.move_to(Point::new(x, 0.0));
                        p.line_to(Point::new(x + stripe_width, 0.0));
                        p.line_to(Point::new(x + stripe_width - size.height, size.height));
                        p.line_to(Point::new(x - size.height, size.height));
                        p.close();
                    });
                    f.fill(&stripe, Color::from_rgba(1.0, 0.20, 0.24, 0.85));
                    x += stripe_pitch;
                }
            });

            // Bright leading edge for emphasis.
            if fill_w < size.width - 1.0 && fill_w > 1.0 {
                let edge = Path::line(
                    Point::new(fill_w, 1.0),
                    Point::new(fill_w, size.height - 1.0),
                );
                frame.stroke(
                    &edge,
                    Stroke::default()
                        .with_color(Color::from_rgb(1.0, 0.30, 0.34))
                        .with_width(1.5),
                );
            }
        });
        vec![geometry]
    }
}

/// Helper to build a rounded-rectangle subpath.
fn rounded_rect(p: &mut canvas::path::Builder, x: f32, y: f32, w: f32, h: f32, r: f32) {
    let r = r.min(w / 2.0).min(h / 2.0);
    p.move_to(Point::new(x + r, y));
    p.line_to(Point::new(x + w - r, y));
    p.arc_to(
        Point::new(x + w, y),
        Point::new(x + w, y + r),
        r,
    );
    p.line_to(Point::new(x + w, y + h - r));
    p.arc_to(
        Point::new(x + w, y + h),
        Point::new(x + w - r, y + h),
        r,
    );
    p.line_to(Point::new(x + r, y + h));
    p.arc_to(
        Point::new(x, y + h),
        Point::new(x, y + h - r),
        r,
    );
    p.line_to(Point::new(x, y + r));
    p.arc_to(
        Point::new(x, y),
        Point::new(x + r, y),
        r,
    );
    p.close();
}