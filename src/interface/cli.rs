use std::error::Error;
use std::io;
use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};
use serde::Serialize;

use crate::agents::llm_client::verify_model_mesh;
use crate::core::case_state::{CasePhase, CaseState, ExecutionMode, Role};
use crate::core::case_vault::CaseVault;
use crate::core::config::AppConfig;
use crate::core::init_case::{InitCaseOptions, init_case};
use crate::core::state_machine::{ToolName, advance_phase, authorize_tool_call};
use crate::core::watch_contain::{ContainmentAction, ContainmentRequest};
use crate::core::watch_contain_exec::{
    dispatch_remote_containment, execute_local_containment, execute_unblock_egress,
};
use crate::core::watch_daemon::{DaemonConfig, autodetect_watch_targets, run_watch_daemon};
use crate::core::watch_pull::{DEFAULT_REMOTE_SPOOL, PullConfig, run_watch_pull};
use crate::core::watch_service::{install_systemd_service, uninstall_systemd_service};
use crate::core::watch_policy::{
    default_policy_path, load_policy_contract, write_default_policy,
};
use crate::core::watch_sensor::{
    DEFAULT_EXCLUDE_PATHS, Tier0Folder, WatchEvent, WatchSpool, inspect_file_meta, is_excluded,
    redact_after_decode, snapshot_proc_net,
};
use crate::tools::capability::CapabilitiesReport;
use crate::tools::timeline::{TimelineFormat, export_utc_timeline};

use super::mcp_server::run_stdio_server;
use super::tui::run_interactive_shell;

#[derive(Debug, Parser)]
#[command(
    name = "svir",
    version,
    about = "svir — Server Vigilance & Incident Response (Pre-Incident Watch & Linux VPS DFIR)"
)]
struct Cli {
    #[arg(long, global = true, value_name = "PATH")]
    config: Option<PathBuf>,
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
enum Commands {
    Shell(MeshTestArgs),
    InitCase(InitCaseArgs),
    McpServer(CaseRootArgs),
    Capabilities,
    MeshTest(MeshTestArgs),
    AdvancePhase(AdvancePhaseArgs),
    ExportTimeline(ExportTimelineArgs),
    Watch(WatchArgs),
}

#[derive(Debug, clap::Args)]
struct WatchArgs {
    #[command(subcommand)]
    action: Option<WatchAction>,
    #[arg(long, value_name = "PATH")]
    policy: Option<PathBuf>,
    #[arg(long, value_name = "FILE")]
    spool: Option<PathBuf>,
    #[arg(long, default_value_t = 256)]
    max_spool_mb: u64,
    #[arg(long, default_value = "local-sensor")]
    device_id: String,
    #[arg(long, value_name = "PATH")]
    scan_path: Option<PathBuf>,
    /// Run continuously as a 24/7 zero-duplicate sensor/monitor loop.
    #[arg(long, default_value_t = false)]
    daemon: bool,
    /// Enable autonomous Device-2 AI triage & periodic threat hunt (off by default on Device 1).
    #[arg(long, default_value_t = false)]
    ai: bool,
    #[arg(long, default_value_t = 10)]
    interval_secs: u64,
    #[arg(long, default_value_t = 300)]
    sweep_secs: u64,
    #[arg(long, default_value_t = 1800)]
    ai_sweep_secs: u64,
    #[arg(long, value_name = "DIR")]
    watch_dir: Vec<PathBuf>,
    #[arg(long, value_name = "FILE")]
    watch_log: Vec<PathBuf>,
    #[arg(long, value_name = "FILE")]
    state: Option<PathBuf>,
    #[arg(long, value_name = "FILE")]
    memory: Option<PathBuf>,
    /// Emit live step-by-step sensor & AI patrol trace to stderr (keeps stdout pure JSON).
    #[arg(short = 'v', long, default_value_t = false)]
    verbose: bool,
    #[arg(long, value_name = "N")]
    max_ticks: Option<u64>,
}

#[derive(Debug, Subcommand)]
enum WatchAction {
    Init {
        #[arg(long, value_name = "PATH")]
        policy: Option<PathBuf>,
    },
    /// One-command zero-config 24/7 watch starter (auto-creates policy & auto-detects logs/dirs).
    Start {
        /// Enable autonomous Device-2 AI triage & periodic threat hunt.
        #[arg(long, default_value_t = false)]
        ai: bool,
        #[arg(long, value_name = "DIR")]
        watch_dir: Vec<PathBuf>,
        #[arg(long, value_name = "FILE")]
        watch_log: Vec<PathBuf>,
        #[arg(long, default_value_t = 10)]
        interval_secs: u64,
        #[arg(long, default_value_t = 300)]
        sweep_secs: u64,
        #[arg(long, default_value_t = 1800)]
        ai_sweep_secs: u64,
        /// Emit live step-by-step sensor & AI patrol trace to stderr.
        #[arg(short = 'v', long, default_value_t = false)]
        verbose: bool,
    },
    /// Install & enable systemd service (vigil-watch.service) for 24/7 auto-start on Linux.
    InstallService {
        /// Enable autonomous Device-2 AI triage & periodic threat hunt in the service.
        #[arg(long, default_value_t = false)]
        ai: bool,
        /// Explicit path to vigil binary (defaults to current executable).
        #[arg(long, value_name = "PATH")]
        bin_path: Option<PathBuf>,
        /// Print generated systemd unit without writing to /etc/systemd/system.
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },
    /// Disable & remove systemd service (vigil-watch.service).
    UninstallService,
    /// Zero-port SSH pull collector on Device 2 (pulls deduplicated spool deltas from Device 1 VPS hosts).
    Pull {
        /// SSH target host(s), e.g. --host ops@100.64.0.10 (repeatable).
        #[arg(long, value_name = "USER@HOST", required = true)]
        host: Vec<String>,
        /// Remote watch_spool.jsonl path on Device 1.
        #[arg(long, default_value = DEFAULT_REMOTE_SPOOL)]
        remote_spool: String,
        /// Enable autonomous Device-2 AI triage & periodic sweep on pulled events.
        #[arg(long, default_value_t = false)]
        ai: bool,
        #[arg(long, default_value_t = 15)]
        interval_secs: u64,
        #[arg(long, default_value_t = 1800)]
        ai_sweep_secs: u64,
    },
    /// Execute a reversible, policy-guarded containment action locally or on a remote VPS via SSH (zero deletion).
    Contain {
        /// Optional SSH target host (Device 2 -> Device 1). Omit to execute locally on Device 1.
        #[arg(long, value_name = "USER@HOST")]
        host: Option<String>,
        /// Remote vigil binary path when --host is set.
        #[arg(long, default_value = "/usr/local/bin/vigil")]
        remote_bin: String,
        /// Reversible allowlisted action: quarantine | restore | pause.
        #[arg(long, value_name = "ACTION")]
        action: String,
        /// Target file path (quarantine/restore) or PID (pause).
        #[arg(long, value_name = "TARGET")]
        target: String,
        /// Quarantine ID (required for restore; auto-generated for quarantine if omitted).
        #[arg(long, value_name = "ID")]
        quarantine_id: Option<String>,
        /// Service name (required when --action pause).
        #[arg(long, default_value = "unknown-proc")]
        service_name: String,
        /// Corroborated signal count (must satisfy policy require_multi_signal_count).
        #[arg(long, default_value_t = 2)]
        signals: u32,
        /// Human/AI reason recorded in audit output.
        #[arg(long, default_value = "operator-approved containment")]
        reason: String,
    },
}

#[derive(Debug, clap::Args)]
struct MeshTestArgs {
    #[arg(long, value_name = "ID")]
    case_id: Option<String>,
    #[arg(long, value_name = "DIR")]
    case_root: Option<PathBuf>,
}

#[derive(Debug, clap::Args)]
struct CaseRootArgs {
    #[arg(long, value_name = "DIR")]
    case_root: Option<PathBuf>,
}

#[derive(Debug, clap::Args)]
struct AdvancePhaseArgs {
    #[arg(long, value_name = "ID")]
    case_id: String,
    #[arg(long, value_enum)]
    to: PhaseArg,
    #[arg(long, value_name = "DIR")]
    case_root: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum PhaseArg {
    Triage,
    DeepDive,
    Synthesis,
}

impl From<PhaseArg> for CasePhase {
    fn from(phase: PhaseArg) -> Self {
        match phase {
            PhaseArg::Triage => Self::Triage,
            PhaseArg::DeepDive => Self::DeepDive,
            PhaseArg::Synthesis => Self::Synthesis,
        }
    }
}

#[derive(Debug, clap::Args)]
struct ExportTimelineArgs {
    #[arg(long, value_name = "ID")]
    case_id: String,
    #[arg(long, value_enum, default_value_t = FormatArg::Json)]
    format: FormatArg,
    #[arg(long, value_name = "DIR")]
    case_root: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum FormatArg {
    Json,
    Csv,
}

impl From<FormatArg> for TimelineFormat {
    fn from(fmt: FormatArg) -> Self {
        match fmt {
            FormatArg::Json => Self::Json,
            FormatArg::Csv => Self::Csv,
        }
    }
}

#[derive(Debug, clap::Args)]
struct InitCaseArgs {
    #[arg(long, value_name = "ID")]
    case_id: String,
    #[arg(long, value_name = "ARCHIVE")]
    archive: PathBuf,
    #[arg(long, value_name = "DIR")]
    case_root: Option<PathBuf>,
    #[arg(long, value_enum)]
    mode: Option<ModeArg>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ModeArg {
    Auto,
    Manual,
}

impl From<ModeArg> for ExecutionMode {
    fn from(mode: ModeArg) -> Self {
        match mode {
            ModeArg::Auto => Self::Auto,
            ModeArg::Manual => Self::Manual,
        }
    }
}

#[derive(Serialize)]
struct InitCaseResponse<'a> {
    status: &'static str,
    phase: crate::core::case_state::CasePhase,
    budget_remaining: u32,
    new_findings_count: usize,
    data: &'a CaseState,
    next_recommended_action: Option<serde_json::Value>,
}

pub fn run() -> Result<(), Box<dyn Error>> {
    let cli = Cli::parse();
    let config = match cli.config {
        Some(path) => AppConfig::load_from(path)?,
        None => AppConfig::load_default()?,
    };

    match cli.command {
        None => run_shell(
            config,
            MeshTestArgs {
                case_id: None,
                case_root: None,
            },
        ),
        Some(Commands::Shell(args)) => run_shell(config, args),
        Some(Commands::InitCase(args)) => run_init_case(config, args),
        Some(Commands::McpServer(args)) => run_mcp_server(config, args),
        Some(Commands::Capabilities) => run_capabilities(config),
        Some(Commands::MeshTest(args)) => run_mesh_test(config, args),
        Some(Commands::AdvancePhase(args)) => run_advance_phase(args),
        Some(Commands::ExportTimeline(args)) => run_export_timeline(args),
        Some(Commands::Watch(args)) => run_watch(args),
    }
}

fn run_watch(args: WatchArgs) -> Result<(), Box<dyn Error>> {
    if let Some(WatchAction::Init { policy }) = args.action {
        let target = match policy {
            Some(p) => p,
            None => default_policy_path()?,
        };
        write_default_policy(&target)?;
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "status": "ok",
                "policy_path": target.display().to_string(),
                "mode": "observe_only",
            }))?
        );
        return Ok(());
    }

    if let Some(WatchAction::InstallService {
        ai,
        bin_path,
        dry_run,
    }) = args.action
    {
        let res = install_systemd_service(bin_path, ai, &args.device_id, dry_run)?;
        println!("{}", serde_json::to_string_pretty(&res)?);
        return Ok(());
    }

    if let Some(WatchAction::UninstallService) = args.action {
        let res = uninstall_systemd_service()?;
        println!("{}", serde_json::to_string_pretty(&res)?);
        return Ok(());
    }

    if let Some(WatchAction::Pull {
        host,
        remote_spool,
        ai,
        interval_secs,
        ai_sweep_secs,
    }) = args.action
    {
        let base_dir = default_case_root()?
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."))
            .to_path_buf();
        let local_spool = args.spool.unwrap_or_else(|| base_dir.join("watch_spool.jsonl"));
        run_watch_pull(PullConfig {
            hosts: host,
            remote_spool,
            local_spool_path: local_spool,
            max_spool_bytes: args.max_spool_mb.saturating_mul(1024 * 1024),
            state_path: args
                .state
                .unwrap_or_else(|| base_dir.join("watch_pull_state.json")),
            interval_secs,
            ai_sweep_secs,
            enable_ai: ai,
            max_ticks: args.max_ticks,
        })?;
        return Ok(());
    }

    if let Some(WatchAction::Contain {
        host,
        remote_bin,
        action,
        target,
        quarantine_id,
        service_name,
        signals,
        reason,
    }) = args.action
    {
        if let Some(remote_host) = host {
            let out = dispatch_remote_containment(
                &remote_host,
                &remote_bin,
                &action,
                &target,
                &service_name,
                &reason,
                quarantine_id.as_deref(),
                signals,
            )?;
            println!("{out}");
            return Ok(());
        }
        let (policy, _) = load_policy_contract(args.policy.as_deref())?;
        let qid = quarantine_id.unwrap_or_else(|| {
            format!("q-{}", chrono::Utc::now().timestamp())
        });
        let act = match action.as_str() {
            "quarantine" => ContainmentAction::QuarantineMove {
                src_path: target,
                quarantine_id: qid,
            },
            "restore" => ContainmentAction::RestoreQuarantine {
                quarantine_id: qid,
                original_path: target,
            },
            "pause" => {
                let pid: u32 = target
                    .parse()
                    .map_err(|_| format!("--target must be numeric PID for pause: '{target}'"))?;
                ContainmentAction::PauseProcess { pid, service_name }
            }
            "block-egress" => ContainmentAction::BlockEgressTemp {
                service_name,
                remote_ip: target,
                ttl_secs: 900,
            },
            "unblock-egress" => {
                let msg = execute_unblock_egress(&target)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "status": "ok",
                        "action": "unblock_egress",
                        "target": target,
                        "detail": msg,
                    }))?
                );
                return Ok(());
            }
            other => {
                return Err(format!(
                    "unsupported action '{other}'; allowed: quarantine, restore, pause, block-egress, unblock-egress (delete is permanently forbidden)"
                )
                .into());
            }
        };
        let req = ContainmentRequest {
            request_id: format!("req-{}", chrono::Utc::now().timestamp()),
            actor: "operator".into(),
            action: act,
            reason,
            signals_count: signals,
            ai_verified: true,
            is_overlay2_path: false,
        };
        let qdir = default_case_root()?
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."))
            .join("quarantine");
        let res = execute_local_containment(&req, &policy, &qdir)?;
        println!("{}", serde_json::to_string_pretty(&res)?);
        return Ok(());
    }

    if let Some(WatchAction::Start {
        ai,
        watch_dir,
        watch_log,
        interval_secs,
        sweep_secs,
        ai_sweep_secs,
        verbose,
    }) = args.action
    {
        let policy_target = match args.policy {
            Some(p) => p,
            None => default_policy_path()?,
        };
        if !policy_target.exists() {
            write_default_policy(&policy_target)?;
        }
        let (policy, _) = load_policy_contract(Some(&policy_target))?;
        let base_dir = default_case_root()?
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."))
            .to_path_buf();
        let spool_path = args.spool.unwrap_or_else(|| base_dir.join("watch_spool.jsonl"));
        let (mut auto_dirs, mut auto_logs) = autodetect_watch_targets();
        auto_dirs.extend(watch_dir);
        auto_logs.extend(watch_log);
        run_watch_daemon(DaemonConfig {
            device_id: args.device_id,
            policy,
            spool_path,
            max_spool_bytes: args.max_spool_mb.saturating_mul(1024 * 1024),
            state_path: args.state.unwrap_or_else(|| base_dir.join("watch_state.json")),
            memory_path: args.memory.unwrap_or_else(|| base_dir.join("threat_memory.json")),
            watch_dirs: auto_dirs,
            watch_logs: auto_logs,
            interval_secs,
            hidden_sweep_secs: sweep_secs,
            ai_sweep_secs,
            enable_ai: ai,
            verbose: verbose || args.verbose,
            max_ticks: args.max_ticks,
        })?;
        return Ok(());
    }

    let (policy, policy_path) = load_policy_contract(args.policy.as_deref())?;
    let spool_path = match args.spool {
        Some(p) => p,
        None => default_case_root()?
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."))
            .join("watch_spool.jsonl"),
    };
    if args.daemon {
        let base_dir = spool_path
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."))
            .to_path_buf();
        let mut watch_dirs = args.watch_dir;
        if let Some(p) = args.scan_path {
            watch_dirs.push(p);
        }
        run_watch_daemon(DaemonConfig {
            device_id: args.device_id,
            policy,
            spool_path: spool_path.clone(),
            max_spool_bytes: args.max_spool_mb.saturating_mul(1024 * 1024),
            state_path: args.state.unwrap_or_else(|| base_dir.join("watch_state.json")),
            memory_path: args.memory.unwrap_or_else(|| base_dir.join("threat_memory.json")),
            watch_dirs,
            watch_logs: args.watch_log,
            interval_secs: args.interval_secs,
            hidden_sweep_secs: args.sweep_secs,
            ai_sweep_secs: args.ai_sweep_secs,
            enable_ai: args.ai,
            verbose: args.verbose,
            max_ticks: args.max_ticks,
        })?;
        return Ok(());
    }
    let mut spool = WatchSpool::open(spool_path, args.max_spool_mb.saturating_mul(1024 * 1024))?;
    let (listeners, net_notes) = snapshot_proc_net(&["tcp", "tcp6", "udp", "udp6", "unix"]);

    let mut folder = Tier0Folder::default();
    let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let net_hits = folder.record(&format!("proc_net_count:{}", listeners.len()));
    let net_seq = spool.append(WatchEvent {
        schema_version: 1,
        device_id: args.device_id.clone(),
        seq_id: 0,
        timestamp_utc: now.clone(),
        tier: "tier_0".into(),
        kind: "proc_net_snapshot".into(),
        hit_count: net_hits,
        summary: format!("{} listeners observed (mode={})", listeners.len(), policy.mode_label()),
        payload_redacted: None,
    })?;

    let mut scanned = serde_json::Value::Null;
    if let Some(path) = args.scan_path {
        let excludes: Vec<String> = DEFAULT_EXCLUDE_PATHS.iter().map(|s| (*s).into()).collect();
        if is_excluded(&path, &excludes) {
            scanned = serde_json::json!({ "skipped": true, "reason": "excluded_path" });
        } else {
            let meta = inspect_file_meta(&path)?;
            let preview = std::fs::read_to_string(&path)
                .ok()
                .map(|s| redact_after_decode(&s));
            let file_seq = spool.append(WatchEvent {
                schema_version: 1,
                device_id: args.device_id,
                seq_id: 0,
                timestamp_utc: now,
                tier: "tier_0".into(),
                kind: "file_inspect".into(),
                hit_count: folder.record(&meta.sha256),
                summary: format!("{} ({} bytes, sha256={})", meta.path, meta.size_bytes, meta.sha256),
                payload_redacted: preview,
            })?;
            scanned = serde_json::json!({ "seq_id": file_seq, "meta": meta });
        }
    }

    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "status": "ok",
            "mode": policy.mode_label(),
            "policy_path": policy_path.map(|p| p.display().to_string()),
            "spool_path": spool.path().display().to_string(),
            "net_seq_id": net_seq,
            "listeners_count": listeners.len(),
            "platform_notes": net_notes,
            "scanned": scanned,
        }))?
    );
    Ok(())
}

fn run_shell(config: AppConfig, args: MeshTestArgs) -> Result<(), Box<dyn Error>> {
    let vault = CaseVault::new(resolve_case_root(args.case_root)?);
    run_interactive_shell(config, vault, args.case_id.as_deref())?;
    Ok(())
}

fn run_mcp_server(config: AppConfig, args: CaseRootArgs) -> Result<(), Box<dyn Error>> {
    let case_root = resolve_case_root(args.case_root)?;
    run_stdio_server(&config, &CaseVault::new(case_root))?;
    Ok(())
}

fn run_capabilities(config: AppConfig) -> Result<(), Box<dyn Error>> {
    let report = CapabilitiesReport::detect(&config);
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

fn run_mesh_test(config: AppConfig, args: MeshTestArgs) -> Result<(), Box<dyn Error>> {
    let report = if let Some(case_id) = args.case_id {
        let vault = CaseVault::new(resolve_case_root(args.case_root)?);
        let mut state = vault.load(&case_id)?;
        let report = verify_model_mesh(&config, Some(&mut state));
        vault.save(&state)?;
        report
    } else {
        verify_model_mesh(&config, None)
    };

    println!("{}", serde_json::to_string_pretty(&report)?);
    if !report.all_ok {
        return Err(report.note.into());
    }
    Ok(())
}

fn run_advance_phase(args: AdvancePhaseArgs) -> Result<(), Box<dyn Error>> {
    let vault = CaseVault::new(resolve_case_root(args.case_root)?);
    let mut state = vault.load(&args.case_id)?;
    advance_phase(&mut state, args.to.into(), Role::Manager)?;
    vault.save(&state)?;
    println!("{}", serde_json::to_string_pretty(&state)?);
    Ok(())
}

fn run_export_timeline(args: ExportTimelineArgs) -> Result<(), Box<dyn Error>> {
    let vault = CaseVault::new(resolve_case_root(args.case_root)?);
    let mut state = vault.load(&args.case_id)?;
    authorize_tool_call(&mut state, &ToolName::ExportUtcTimeline, &Role::Manager)?;
    let workspace = vault.root().join(&state.case_id).join("workspace");
    let result = export_utc_timeline(&workspace, &state, args.format.into())?;
    vault.save(&state)?;
    println!("{}", serde_json::to_string_pretty(&result)?);
    Ok(())
}

fn resolve_case_root(explicit: Option<PathBuf>) -> Result<PathBuf, io::Error> {
    match explicit {
        Some(path) => Ok(path),
        None => default_case_root(),
    }
}

fn run_init_case(config: AppConfig, args: InitCaseArgs) -> Result<(), Box<dyn Error>> {
    let mode = args
        .mode
        .map(ExecutionMode::from)
        .unwrap_or(config.orchestrator.default_mode);
    let case_root = match args.case_root {
        Some(path) => path,
        None => default_case_root()?,
    };
    let options = InitCaseOptions {
        max_calls: config.orchestrator.tool_budget.max_calls,
        extraction_limits: config.extraction_limits()?,
    };
    let state = init_case(
        &CaseVault::new(case_root),
        args.case_id,
        args.archive,
        mode,
        options,
    )?;
    let response = InitCaseResponse {
        status: "ok",
        phase: state.current_phase,
        budget_remaining: state.tool_budget.max_calls - state.tool_budget.used_calls,
        new_findings_count: 0,
        data: &state,
        next_recommended_action: None,
    };

    println!("{}", serde_json::to_string_pretty(&response)?);
    Ok(())
}

fn default_case_root() -> Result<PathBuf, io::Error> {
    dirs::data_local_dir()
        .map(|path| path.join("vps-forensic-mcp").join("cases"))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "the operating system data directory is unavailable; pass --case-root",
            )
        })
}
