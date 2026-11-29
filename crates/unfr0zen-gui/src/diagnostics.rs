//! Read-only diagnostics over an explicitly selected SSH endpoint.
use eframe::egui;
use std::collections::{BTreeMap, VecDeque};
use std::io::Read;
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

const SCRIPT: &str = r#"
echo SECTION:memory
cat /proc/meminfo
echo SECTION:cpu
head -n 1 /proc/stat
echo SECTION:uptime
cat /proc/uptime
echo SECTION:power
for d in /sys/class/power_supply/*; do
  for k in capacity voltage_now current_now current_max online status; do
    if [ -r "$d/$k" ]; then printf '%s/%s=' "${d##*/}" "$k"; cat "$d/$k"; fi
  done
done
echo SECTION:storage
df -k
echo SECTION:partitions
cat /proc/mtd
echo SECTION:thermal
for d in /sys/class/thermal/thermal_zone*; do
  if [ -r "$d/temp" ]; then printf '%s=' "${d##*/}"; cat "$d/temp"; fi
done
echo SECTION:processes
for d in /proc/[0-9]*; do
  [ -r "$d/stat" ] && cat "$d/stat"
done
echo SECTION:end
"#;

type Sections = BTreeMap<String, String>;

fn parse(raw: &str) -> Sections {
    let mut sections = Sections::new();
    let mut name = String::new();
    for line in raw.lines() {
        if let Some(section) = line.strip_prefix("SECTION:") {
            name = section.to_owned();
        } else if !name.is_empty() {
            let value = sections.entry(name.clone()).or_default();
            value.push_str(line);
            value.push('\n');
        }
    }
    sections
}

fn mem(s: &Sections, key: &str) -> Option<u64> {
    s.get("memory")?.lines().find_map(|line| {
        let (k, v) = line.split_once(':')?;
        if k == key { v.split_whitespace().next()?.parse().ok() } else { None }
    })
}

fn cpu(s: &Sections) -> Option<(u64, u64)> {
    let values: Vec<u64> = s.get("cpu")?.split_whitespace().skip(1).take(8)
        .map(str::parse).collect::<Result<_, _>>().ok()?;
    if values.len() < 4 { return None; }
    Some((values.iter().sum(), values[3] + values.get(4).copied().unwrap_or(0)))
}

fn sample(host: String, key: String) -> Result<Sections, String> {
    if host.is_empty() || !host.chars().all(|c| c.is_ascii_alphanumeric() || ".:-".contains(c))
        || host.starts_with('-') {
        return Err("Enter a hostname or IP address, without a username.".into());
    }
    let mut cmd = Command::new("ssh");
    cmd.args(["-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "-o",
        "StrictHostKeyChecking=yes", "-o", "ServerAliveInterval=3", "-o", "ServerAliveCountMax=1"]);
    if !key.is_empty() { cmd.arg("-i").arg(key); }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000);
    }
    let mut child = cmd.arg(format!("root@{host}")).arg(SCRIPT)
        .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null())
        .spawn().map_err(|e| format!("Cannot start OpenSSH: {e}"))?;
    let out = child.stdout.take().ok_or("No SSH output")?;
    let reader = std::thread::spawn(move || {
        let mut data = String::new();
        out.take(2 * 1024 * 1024).read_to_string(&mut data).map(|_| data)
    });
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if start.elapsed() < Duration::from_secs(12) => {
                std::thread::sleep(Duration::from_millis(50));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("SSH diagnostics timed out.".into());
            }
        }
    };
    let raw = reader.join().map_err(|_| "SSH reader failed")?.map_err(|e| e.to_string())?;
    if !status.success() || !raw.lines().any(|l| l.trim() == "SECTION:end") {
        return Err("SSH failed or returned incomplete data. Verify the host key and key-based login in a terminal.".into());
    }
    Ok(parse(&raw))
}

#[derive(Default)]
pub struct Diagnostics {
    host: String,
    key: String,
    live: bool,
    pending: Option<Receiver<Result<Sections, String>>>,
    last: Option<Instant>,
    data: Sections,
    error: String,
    history: VecDeque<(f32, f32)>,
    previous_cpu: Option<(u64, u64)>,
    cpu_percent: Option<f32>,
}

impl Diagnostics {
    pub fn busy(&self) -> bool { self.pending.is_some() }

    pub fn pause(&mut self) { self.live = false; }

    pub fn poll(&mut self) {
        let Some(rx) = &self.pending else { return };
        match rx.try_recv() {
            Ok(result) => {
                self.pending = None;
                self.last = Some(Instant::now());
                match result {
                    Ok(data) => {
                        self.error.clear();
                        let next = cpu(&data);
                        self.cpu_percent = next.zip(self.previous_cpu).and_then(|((t,i),(pt,pi))| {
                            let dt = t.checked_sub(pt)?;
                            let di = i.checked_sub(pi)?;
                            (dt > 0 && di <= dt).then(|| 100.0 * (dt-di) as f32 / dt as f32)
                        });
                        self.previous_cpu = next;
                        if let Some((total, available)) = mem(&data,"MemTotal").zip(mem(&data,"MemAvailable")) {
                            if total > 0 && available <= total {
                                self.history.push_back((100.0*(total-available) as f32/total as f32,
                                    self.cpu_percent.unwrap_or(f32::NAN)));
                                if self.history.len() > 150 { self.history.pop_front(); }
                            }
                        }
                        self.data = data;
                    }
                    Err(e) => { self.error = e; self.live = false; self.previous_cpu = None; }
                }
            }
            Err(mpsc::TryRecvError::Disconnected) => {
                self.pending = None;
                self.live = false;
                self.error = "Diagnostics worker stopped.".into();
            }
            Err(mpsc::TryRecvError::Empty) => {}
        }
    }

    pub fn ui(&mut self, ui: &mut egui::Ui, allowed: bool) {
        self.poll();
        ui.label("Read-only SSH monitoring. First verify the device's SSH host key in your terminal.");
        let busy = self.busy();
        ui.add_enabled_ui(!busy && !self.live, |ui| {
            ui.horizontal(|ui| {
                ui.label("Host / IP");
                if ui.text_edit_singleline(&mut self.host).changed() {
                    self.data.clear(); self.history.clear(); self.previous_cpu = None; self.cpu_percent = None;
                }
            });
            ui.horizontal(|ui| {
                ui.label("Private key path (optional)");
                ui.text_edit_singleline(&mut self.key);
            });
        });
        let mut refresh = false;
        ui.horizontal(|ui| {
            refresh = ui.add_enabled(allowed && !busy, egui::Button::new("Refresh")).clicked();
            ui.add_enabled_ui(allowed, |ui| { ui.checkbox(&mut self.live, "Live (2 seconds)"); });
            if busy { ui.spinner(); }
            if let Some(at) = self.last { ui.label(format!("Last attempt {} s ago", at.elapsed().as_secs())); }
        });
        if !allowed { self.live = false; }
        if allowed && !busy && (refresh || (self.live && self.last.is_none_or(|t| t.elapsed() >= Duration::from_secs(2)))) {
            let (tx, rx) = mpsc::channel();
            let (host, key, ctx) = (self.host.clone(), self.key.clone(), ui.ctx().clone());
            self.pending = Some(rx);
            std::thread::spawn(move || { let _ = tx.send(sample(host,key)); ctx.request_repaint(); });
        }
        if self.live || self.busy() { ui.ctx().request_repaint_after(Duration::from_millis(250)); }
        if !self.error.is_empty() { ui.colored_label(crate::BAD, &self.error); ui.label("Displayed readings may be stale."); }
        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.heading("Memory");
            for key in ["MemTotal","MemFree","MemAvailable","CmaTotal","CmaFree"] {
                ui.label(format!("{key}: {}", mem(&self.data,key).map_or("Unavailable".into(), |v| format!("{:.1} MiB", v as f64/1024.0))));
            }
            if let Some((t,a)) = mem(&self.data,"MemTotal").zip(mem(&self.data,"MemAvailable")) {
                if t > 0 && a <= t { ui.add(egui::ProgressBar::new((t-a) as f32/t as f32).text(format!("Used / unavailable: {:.1} MiB", (t-a) as f64/1024.0))); }
            }
            ui.heading("CPU");
            ui.label(self.cpu_percent.map_or("Needs two samples".into(), |v| format!("{v:.1}%")));
            ui.label("History: memory (blue), CPU (green), 150 samples");
            let (rect, _) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 100.0), egui::Sense::hover());
            for (index, color) in [(0,egui::Color32::LIGHT_BLUE),(1,egui::Color32::LIGHT_GREEN)] {
                let points: Vec<_> = self.history.iter().enumerate().map(|(i,(m,c))| {
                    let v = if index == 0 {*m} else {*c};
                    egui::pos2(rect.left()+rect.width()*i as f32/149.0,rect.bottom()-rect.height()*v/100.0)
                }).collect();
                for pair in points.windows(2) {
                    if pair.iter().all(|p| p.y.is_finite()) { ui.painter().line_segment([pair[0],pair[1]],egui::Stroke::new(1.5,color)); }
                }
            }
            for (section,title) in [("power","Battery and power (raw sysfs units)"),("uptime","Uptime (seconds)"),("storage","Storage (KiB)"),("partitions","NAND partitions"),("thermal","Thermal sensors (raw units)"),("processes","Process statistics (Linux /proc/stat format)")] {
                ui.collapsing(title, |ui| {
                    ui.monospace(self.data.get(section).map_or("Unavailable",String::as_str));
                });
            }
            ui.label("Battery percentage is reported only if the device exposes capacity. No voltage-based estimate.");
            if ui.button("Copy privacy-limited report").clicked() {
                let mut report = String::from("Unfr0zen diagnostics\n");
                for key in ["MemTotal","MemFree","MemAvailable","CmaTotal","CmaFree"] {
                    if let Some(v) = mem(&self.data,key) { report.push_str(&format!("{key}: {v} KiB\n")); }
                }
                if let Some(v) = self.cpu_percent { report.push_str(&format!("CPU: {v:.1}%\n")); }
                ui.ctx().copy_text(report);
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_memory_and_cpu() {
        let s = parse("SECTION:memory\nMemTotal: 512000 kB\nMemAvailable: 256000 kB\nSECTION:cpu\ncpu 10 0 20 70 0 0 0 0\nSECTION:end\n");
        assert_eq!(mem(&s,"MemTotal"),Some(512000));
        assert_eq!(mem(&s,"CmaFree"),None);
        assert_eq!(cpu(&s),Some((100,70)));
    }
}
