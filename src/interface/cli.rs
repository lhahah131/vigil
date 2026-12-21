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
use crate::tools::capability::CapabilitiesReport;
use crate::tools::timeline::{TimelineFormat, export_utc_timeline};

use super::mcp_server::run_stdio_server;
use super::tui::run_interactive_shell;

#[derive(Debug, Parser)]
#[command(
    name = "vigil",
    version,
    about = "vigil — Linux VPS forensic case tools & MCP server"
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
    }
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
