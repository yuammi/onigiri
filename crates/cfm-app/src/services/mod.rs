//! Application service layer implementing all 67 Onigiri IPC commands.

pub mod agent;
pub mod extension;
pub mod kernel;
pub mod profile;
pub mod proxy;
pub mod settings;
pub mod trash;
pub mod vault;

pub use agent::{AgentService, AGENT_KEY_TOKEN_PREFIX};
pub use extension::ExtensionService;
pub use kernel::KernelService;
pub use profile::ProfileService;
pub use proxy::ProxyService;
pub use settings::SettingsService;
pub use trash::TrashService;
pub use vault::VaultService;
