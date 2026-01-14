use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;

use clap::Parser;
use eframe::egui;

use stud_scaner_rs::brute::{brute_attempt, Service};
use stud_scaner_rs::i18n::{I18n, Lang};

#[derive(Parser, Debug)]
#[command(author, version, about = "Stud_Scaner Brute GUI", disable_help_subcommand = true)]
struct GuiArgs {
    #[arg(long = "ip")]
    ip: String,
    #[arg(long = "port")]
    port: u16,
    #[arg(long = "service")]
    service: String,
    #[arg(long = "lang")]
    lang: Option<String>,
}

#[derive(Debug)]
enum BruteEvent {
    Status(String),
    Success(String, String),
    Failed,
    Error(String),
    Finished,
}

struct BruteApp {
    i18n: I18n,
    service: Service,
    ip: String,
    port: u16,
    dict_path: Option<String>,
    status: String,
    running: bool,
    receiver: Option<Receiver<BruteEvent>>,
}

impl BruteApp {
    fn new(i18n: I18n, service: Service, ip: String, port: u16) -> Self {
        Self {
            status: i18n.gui_status_idle().to_string(),
            i18n,
            service,
            ip,
            port,
            dict_path: None,
            running: false,
            receiver: None,
        }
    }

    fn start_brute(&mut self) {
        if self.running {
            return;
        }

        let dict_path = match self.dict_path.clone() {
            Some(path) => path,
            None => {
                self.status = self.i18n.gui_status_file_missing().to_string();
                return;
            }
        };

        let (tx, rx) = mpsc::channel();
        let ip = self.ip.clone();
        let port = self.port;
        let service = self.service;

        self.running = true;
        self.status = self.i18n.gui_status_running().to_string();
        self.receiver = Some(rx);

        thread::spawn(move || {
            if let Err(err) = brute_worker(&tx, service, &ip, port, &dict_path) {
                let _ = tx.send(BruteEvent::Error(err));
            }
        });
    }

    fn poll_events(&mut self) {
        if let Some(rx) = &self.receiver {
            while let Ok(event) = rx.try_recv() {
                match event {
                    BruteEvent::Status(msg) => {
                        self.status = msg;
                    }
                    BruteEvent::Success(user, pass) => {
                        self.status = self.i18n.gui_status_success(&user, &pass);
                        self.running = false;
                    }
                    BruteEvent::Failed => {
                        self.status = self.i18n.gui_status_failed().to_string();
                        self.running = false;
                    }
                    BruteEvent::Error(msg) => {
                        self.status = self.i18n.gui_status_error(&msg);
                        self.running = false;
                    }
                    BruteEvent::Finished => {
                        self.running = false;
                    }
                }
            }
        }
    }
}

impl eframe::App for BruteApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_events();

        egui::CentralPanel::default().show(ctx, |ui| {
            ui.heading(self.i18n.gui_title(self.service.as_str(), &self.ip, self.port));
            ui.add_space(8.0);

            ui.horizontal(|ui| {
                ui.label(self.i18n.gui_dict_label());
                if ui.button(self.i18n.gui_choose_file()).clicked() {
                    if let Some(path) = rfd::FileDialog::new().pick_file() {
                        self.dict_path = Some(path.display().to_string());
                        if let Some(path) = &self.dict_path {
                            self.status = self.i18n.gui_status_file_loaded(path);
                        }
                    }
                }
                if let Some(path) = &self.dict_path {
                    ui.label(path);
                }
            });

            ui.add_space(12.0);
            ui.horizontal(|ui| {
                let start_enabled = !self.running;
                if ui.add_enabled(start_enabled, egui::Button::new(self.i18n.gui_start())).clicked() {
                    self.start_brute();
                }
                if ui.button(self.i18n.gui_cancel()).clicked() {
                    std::process::exit(0);
                }
            });

            ui.add_space(12.0);
            ui.separator();
            ui.label(&self.status);
        });

        ctx.request_repaint_after(std::time::Duration::from_millis(100));
    }
}

fn brute_worker(
    tx: &Sender<BruteEvent>,
    service: Service,
    ip: &str,
    port: u16,
    dict_path: &str,
) -> Result<(), String> {
    let entries = load_dict(dict_path)?;
    if entries.is_empty() {
        let _ = tx.send(BruteEvent::Failed);
        return Ok(());
    }

    for (user, pass) in entries {
        let _ = tx.send(BruteEvent::Status(format!("{}:{}", user, pass)));
        if brute_attempt(service, ip, port, &user, &pass) {
            let _ = tx.send(BruteEvent::Success(user, pass));
            let _ = tx.send(BruteEvent::Finished);
            return Ok(());
        }
    }

    let _ = tx.send(BruteEvent::Failed);
    let _ = tx.send(BruteEvent::Finished);
    Ok(())
}

fn load_dict(path: &str) -> Result<Vec<(String, String)>, String> {
    let content = std::fs::read_to_string(path).map_err(|_| "failed to read dictionary".to_string())?;
    let mut entries = Vec::new();
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some((user, pass)) = line.split_once(':') {
            entries.push((user.trim().to_string(), pass.trim().to_string()));
        }
    }
    Ok(entries)
}

fn resolve_lang(lang_arg: Option<String>) -> Lang {
    if let Some(lang) = lang_arg {
        if let Some(parsed) = Lang::from_code(&lang) {
            return parsed;
        }
    }
    if let Ok(env_lang) = std::env::var("SCANER_LANG") {
        if let Some(parsed) = Lang::from_code(&env_lang) {
            return parsed;
        }
    }
    Lang::En
}

fn main() -> eframe::Result<()> {
    let args = GuiArgs::parse();
    let lang = resolve_lang(args.lang);
    let i18n = I18n::new(lang);
    let service = match Service::from_code(&args.service) {
        Some(service) => service,
        None => {
            eprintln!("Unsupported service: {}", args.service);
            return Ok(());
        }
    };

    let options = eframe::NativeOptions::default();
    let ip = args.ip;
    let port = args.port;
    eframe::run_native(
        "Stud_Scaner Brute GUI",
        options,
        Box::new(move |_cc| Box::new(BruteApp::new(i18n, service, ip, port))),
    )
}
