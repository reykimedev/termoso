//! Kubernetes resource quantities (`250m`, `1.5`, `512Mi`, `1G`) and how they are shown.

/// CPU in cores: `250m` = 0.25, `1500000n` = 0.0015, `2` = 2.
pub fn cpu(q: &str) -> Option<f64> {
    let q = q.trim();
    let (num, mul) = if let Some(n) = q.strip_suffix('n') {
        (n, 1e-9)
    } else if let Some(n) = q.strip_suffix('u') {
        (n, 1e-6)
    } else if let Some(n) = q.strip_suffix('m') {
        (n, 1e-3)
    } else {
        (q, 1.0)
    };
    num.parse::<f64>()
        .ok()
        .filter(|v| v.is_finite())
        .map(|v| v * mul)
}

/// Bytes: `512Mi`, `1G`, `1000Ki`, `123456`, `1e3`.
pub fn bytes(q: &str) -> Option<f64> {
    let q = q.trim();
    const SUFFIXES: &[(&str, f64)] = &[
        ("Ki", 1024.0),
        ("Mi", 1024.0 * 1024.0),
        ("Gi", 1024.0 * 1024.0 * 1024.0),
        ("Ti", 1024.0 * 1024.0 * 1024.0 * 1024.0),
        ("Pi", 1024.0 * 1024.0 * 1024.0 * 1024.0 * 1024.0),
        ("k", 1e3),
        ("M", 1e6),
        ("G", 1e9),
        ("T", 1e12),
        ("P", 1e15),
        ("m", 1e-3),
    ];
    for (s, mul) in SUFFIXES {
        if let Some(n) = q.strip_suffix(s) {
            return n
                .parse::<f64>()
                .ok()
                .filter(|v| v.is_finite())
                .map(|v| v * mul);
        }
    }
    q.parse::<f64>().ok().filter(|v| v.is_finite())
}

/// `1.5 GiB`, `300 MiB`, `12 KiB`.
pub fn fmt_bytes(b: f64) -> String {
    const UNITS: &[&str] = &["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    let mut v = b.max(0.0);
    let mut i = 0;
    while v >= 1024.0 && i + 1 < UNITS.len() {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 || v >= 100.0 {
        format!("{v:.0} {}", UNITS[i])
    } else {
        format!("{v:.1} {}", UNITS[i])
    }
}

/// `250m`, `1.2` cores.
pub fn fmt_cpu(c: f64) -> String {
    if c < 1.0 {
        format!("{:.0}m", c * 1000.0)
    } else {
        format!("{c:.1}")
    }
}

pub fn fmt_percent(p: f64) -> String {
    format!("{:.0}%", p.max(0.0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_units() {
        assert_eq!(cpu("250m"), Some(0.25));
        assert_eq!(cpu("2"), Some(2.0));
        assert!((cpu("1500000n").unwrap() - 0.0015).abs() < 1e-12);
        assert_eq!(cpu("x"), None);
    }

    #[test]
    fn byte_units() {
        assert_eq!(bytes("512Mi"), Some(512.0 * 1024.0 * 1024.0));
        assert_eq!(bytes("1G"), Some(1e9));
        assert_eq!(bytes("1000Ki"), Some(1_024_000.0));
        assert_eq!(bytes("123"), Some(123.0));
        assert_eq!(fmt_bytes(1536.0 * 1024.0 * 1024.0), "1.5 GiB");
        assert_eq!(fmt_bytes(300.0 * 1024.0 * 1024.0), "300 MiB");
        assert_eq!(fmt_cpu(0.25), "250m");
    }
}
