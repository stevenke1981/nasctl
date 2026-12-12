pub mod access;
pub mod inspect;
pub mod manage;
pub mod security;
pub mod watch;

use crate::context::Ctx;
use crate::error::Result;
use crate::outcome::Outcome;

#[derive(Debug, clap::Subcommand)]
pub enum Command {
    /// Write the configuration, sign in once and pin the certificate
    Setup(access::setup::Args),
    /// Check configuration, address, certificate, sign-in and permissions
    Doctor(access::doctor::Args),
    /// Sign in and keep the session; optionally store the password
    Login(access::login::Args),
    /// End the kept session; optionally delete the stored password
    Logout(access::logout::Args),
    /// Show how nasctl is signed in
    Whoami(access::whoami::Args),
    /// List or reset trusted TLS certificates
    Trust(access::trust::Args),
    /// Create or show the configuration
    Config(access::config::Args),
    /// Call any DSM Web API
    Api(access::api::Args),
    /// Model, DSM version, uptime and security advisories
    Status(inspect::status::Args),
    /// Disks, pools, volumes, UPS, CPU and memory
    Health(inspect::health::Args),
    /// RAID members, missing disks and why a pool is degraded
    Storage(inspect::storage::Args),
    /// File services, SSH, QuickConnect and auto block
    Services(inspect::services::Args),
    /// Shared folders, packages, users, containers and tasks
    Inventory(inspect::inventory::Args),
    /// Sign-ins by account and address
    Logs(inspect::logs::Args),
    /// Why the NAS beeps, and silence it
    Beep(inspect::beep::Args),
    /// Find Synology devices on the local network
    Discover(inspect::discover::Args),
    /// Test which ports answer on the LAN and public address
    Exposure(inspect::exposure::Args),
    /// List volumes or change their access-time setting
    Volume(inspect::volume::Args),
    /// List, start, stop, install or uninstall packages
    Pkg(inspect::pkg::Args),
    /// Audit against known attacks; fix and contain
    Incident(security::incident::Args),
    /// Search the shared folders for ransomware traces
    RansomScan(security::ransom_scan::Args),
    /// Containers, images, logs and compose projects
    Docker(manage::docker::Args),
    /// List, upload, download and delete files
    Fs(manage::fs::Args),
    /// Run a script once as root
    RootExec(manage::root_exec::Args),
    /// Show the network or change an interface
    Net(manage::net::Args),
    /// Show or set time zone and time server
    Time(manage::time::Args),
    /// Scheduled tasks
    Task(manage::task::Args),
    /// Check for, download and install DSM updates
    Upgrade(manage::upgrade::Args),
    /// Check health and security; push changes to a webhook
    Alert(watch::alert::Args),
    /// Model Context Protocol server on stdio
    Mcp(watch::mcp::Args),
}

pub fn run(ctx: &Ctx, command: &Command) -> Result<Outcome> {
    match command {
        Command::Setup(a) => access::setup::run(ctx, a),
        Command::Doctor(a) => access::doctor::run(ctx, a),
        Command::Login(a) => access::login::run(ctx, a),
        Command::Logout(a) => access::logout::run(ctx, a),
        Command::Whoami(a) => access::whoami::run(ctx, a),
        Command::Trust(a) => access::trust::run(ctx, a),
        Command::Config(a) => access::config::run(ctx, a),
        Command::Api(a) => access::api::run(ctx, a),
        Command::Status(a) => inspect::status::run(ctx, a),
        Command::Health(a) => inspect::health::run(ctx, a),
        Command::Storage(a) => inspect::storage::run(ctx, a),
        Command::Services(a) => inspect::services::run(ctx, a),
        Command::Inventory(a) => inspect::inventory::run(ctx, a),
        Command::Logs(a) => inspect::logs::run(ctx, a),
        Command::Beep(a) => inspect::beep::run(ctx, a),
        Command::Discover(a) => inspect::discover::run(ctx, a),
        Command::Exposure(a) => inspect::exposure::run(ctx, a),
        Command::Volume(a) => inspect::volume::run(ctx, a),
        Command::Pkg(a) => inspect::pkg::run(ctx, a),
        Command::Incident(a) => security::incident::run(ctx, a),
        Command::RansomScan(a) => security::ransom_scan::run(ctx, a),
        Command::Docker(a) => manage::docker::run(ctx, a),
        Command::Fs(a) => manage::fs::run(ctx, a),
        Command::RootExec(a) => manage::root_exec::run(ctx, a),
        Command::Net(a) => manage::net::run(ctx, a),
        Command::Time(a) => manage::time::run(ctx, a),
        Command::Task(a) => manage::task::run(ctx, a),
        Command::Upgrade(a) => manage::upgrade::run(ctx, a),
        Command::Alert(a) => watch::alert::run(ctx, a),
        Command::Mcp(a) => watch::mcp::run(ctx, a),
    }
}
