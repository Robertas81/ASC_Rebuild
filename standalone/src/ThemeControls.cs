using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace ASCStudio
{
    public class ThemePalette
    {
        public Color Bg;
        public Color BgElev;
        public Color BgCard;
        public Color Border;
        public Color Text;
        public Color Muted;
        public Color Accent;
        public Color Accent2;
        public Color Good;
        public Color Warn;
        public Color Danger;

        public static ThemePalette Dark()
        {
            return new ThemePalette
            {
                Bg = Color.FromArgb(11, 19, 30),
                BgElev = Color.FromArgb(17, 29, 44),
                BgCard = Color.FromArgb(21, 36, 54),
                Border = Color.FromArgb(35, 56, 82),
                Text = Color.FromArgb(230, 240, 250),
                Muted = Color.FromArgb(142, 167, 194),
                Accent = Color.FromArgb(0, 217, 190),
                Accent2 = Color.FromArgb(0, 152, 255),
                Good = Color.FromArgb(16, 217, 139),
                Warn = Color.FromArgb(245, 158, 11),
                Danger = Color.FromArgb(244, 63, 94)
            };
        }

        public static ThemePalette Light()
        {
            return new ThemePalette
            {
                Bg = Color.FromArgb(238, 243, 248),
                BgElev = Color.FromArgb(255, 255, 255),
                BgCard = Color.FromArgb(255, 255, 255),
                Border = Color.FromArgb(208, 220, 232),
                Text = Color.FromArgb(16, 32, 51),
                Muted = Color.FromArgb(86, 110, 136),
                Accent = Color.FromArgb(0, 169, 149),
                Accent2 = Color.FromArgb(0, 119, 212),
                Good = Color.FromArgb(10, 168, 108),
                Warn = Color.FromArgb(217, 119, 6),
                Danger = Color.FromArgb(225, 29, 72)
            };
        }
    }

    public static class IconFactory
    {
        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool DestroyIcon(IntPtr hIcon);

        public static Icon CreateShieldIcon()
        {
            using (Bitmap bmp = new Bitmap(32, 32))
            using (Graphics g = Graphics.FromImage(bmp))
            {
                g.SmoothingMode = SmoothingMode.AntiAlias;
                g.Clear(Color.Transparent);

                using (SolidBrush bg = new SolidBrush(Color.FromArgb(13, 21, 32)))
                {
                    g.FillEllipse(bg, 1, 1, 30, 30);
                }
                Point[] shield =
                {
                    new Point(16, 4), new Point(26, 8), new Point(26, 16),
                    new Point(22, 23), new Point(16, 27), new Point(10, 23),
                    new Point(6, 16), new Point(6, 8)
                };
                using (Pen p = new Pen(Color.FromArgb(0, 217, 190), 2.2f))
                {
                    g.DrawPolygon(p, shield);
                }
                using (Pen ck = new Pen(Color.FromArgb(0, 217, 190), 2.6f))
                {
                    ck.StartCap = LineCap.Round;
                    ck.EndCap = LineCap.Round;
                    g.DrawLines(ck, new[] { new Point(11, 16), new Point(15, 20), new Point(22, 12) });
                }
                IntPtr hIcon = bmp.GetHicon();
                try
                {
                    using (Icon temp = Icon.FromHandle(hIcon))
                    {
                        return (Icon)temp.Clone();
                    }
                }
                finally
                {
                    DestroyIcon(hIcon);
                }
            }
        }
    }

    public class ScanOrbControl : Control
    {
        private bool _hover;
        private int _progress;
        private bool _active;
        private string _centerTitle = "SCAN";
        private string _centerSub = "1-Click PC Care";
        private ThemePalette _theme = ThemePalette.Dark();

        public ScanOrbControl()
        {
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.UserPaint | ControlStyles.ResizeRedraw, true);
            Size = new Size(196, 196);
            Cursor = Cursors.Hand;
        }

        public void SetTheme(ThemePalette p) { _theme = p; Invalidate(); }

        public void SetState(bool active, int progress, string title, string sub)
        {
            _active = active;
            _progress = Math.Max(0, Math.Min(100, progress));
            _centerTitle = title;
            _centerSub = sub;
            Invalidate();
        }

        protected override void OnMouseEnter(EventArgs e) { _hover = true; Invalidate(); base.OnMouseEnter(e); }
        protected override void OnMouseLeave(EventArgs e) { _hover = false; Invalidate(); base.OnMouseLeave(e); }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.Clear(Parent != null ? Parent.BackColor : _theme.Bg);

            int pad = 12;
            Rectangle rect = new Rectangle(pad, pad, Width - pad * 2, Height - pad * 2);

            using (GraphicsPath path = new GraphicsPath())
            {
                path.AddEllipse(rect);
                using (PathGradientBrush pgb = new PathGradientBrush(path))
                {
                    pgb.CenterColor = Color.FromArgb(_hover ? 72 : 46, _theme.Accent);
                    pgb.SurroundColors = new[] { _theme.BgCard };
                    g.FillEllipse(pgb, rect);
                }
            }

            using (Pen outer = new Pen(Color.FromArgb(75, _theme.Border), 6f))
            {
                g.DrawEllipse(outer, rect);
            }

            if (_active)
            {
                float sweep = Math.Max(12f, (_progress * 360f) / 100f);
                using (Pen prog = new Pen(_theme.Accent, 7f))
                {
                    prog.StartCap = LineCap.Round;
                    prog.EndCap = LineCap.Round;
                    g.DrawArc(prog, rect, -90f, sweep);
                }
            }
            else
            {
                using (Pen ring = new Pen(_hover ? _theme.Accent : Color.FromArgb(190, _theme.Accent), 3.2f))
                {
                    g.DrawEllipse(ring, rect);
                }
                Rectangle dashed = new Rectangle(4, 4, Width - 8, Height - 8);
                using (Pen dp = new Pen(Color.FromArgb(95, _theme.Accent), 1.5f))
                {
                    dp.DashStyle = DashStyle.Dash;
                    g.DrawEllipse(dp, dashed);
                }
            }

            using (Font fTitle = new Font("Segoe UI", _active ? 24f : 22f, FontStyle.Bold))
            using (Font fSub = new Font("Segoe UI", 9.2f, FontStyle.Regular))
            using (SolidBrush bAccent = new SolidBrush(_theme.Accent))
            using (SolidBrush bMuted = new SolidBrush(_theme.Muted))
            {
                StringFormat sf = new StringFormat { Alignment = StringAlignment.Center, LineAlignment = StringAlignment.Center };
                g.DrawString(_centerTitle, fTitle, bAccent, new RectangleF(0, Height * 0.28f, Width, Height * 0.30f), sf);
                g.DrawString(_centerSub, fSub, bMuted, new RectangleF(16, Height * 0.56f, Width - 32, Height * 0.22f), sf);
            }
        }
    }

    public class SparklineControl : Control
    {
        private readonly List<double> _points = new List<double>();
        private ThemePalette _theme = ThemePalette.Dark();

        public SparklineControl()
        {
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.UserPaint | ControlStyles.ResizeRedraw, true);
            Size = new Size(220, 44);
        }

        public void SetTheme(ThemePalette p) { _theme = p; Invalidate(); }

        public void PushValue(double v)
        {
            _points.Add(Math.Max(0.0, Math.Min(100.0, v)));
            if (_points.Count > 36) _points.RemoveAt(0);
            Invalidate();
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.Clear(_theme.Bg);
            using (Pen border = new Pen(_theme.Border, 1f))
            {
                g.DrawRectangle(border, 0, 0, Width - 1, Height - 1);
            }
            if (_points.Count < 2) return;

            PointF[] pts = new PointF[_points.Count];
            for (int i = 0; i < _points.Count; i++)
            {
                float x = (float)(i * (Width - 6)) / (_points.Count - 1) + 3f;
                float y = Height - 3f - (float)((_points[i] / 100.0) * (Height - 6));
                pts[i] = new PointF(x, y);
            }
            using (Pen line = new Pen(_theme.Accent, 2f))
            {
                g.DrawLines(line, pts);
            }
        }
    }
}
