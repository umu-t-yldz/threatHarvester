pub mod models;
pub mod sources;
pub mod engine;

use clap::Parser;
use log::{info, error, warn};
use dotenv::dotenv;

#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Args {
    /// Name of the Threat Actor or Malware Family
    #[arg(short, long)]
    target: String,

    /// Type of target (ACTOR | MALWARE)
    #[arg(short = 'T', long, default_value = "MALWARE")]
    type_: String,

    /// Number of days to look back
    #[arg(short, long, default_value_t = 30)]
    days: u32,

    /// Output format (json | csv)
    #[arg(short, long, default_value = "json")]
    output: String,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // 1. Load environment variables from .env file
    dotenv().ok();
    
    // 2. Initialize logger
    env_logger::init();
    
    let args = Args::parse();
    info!("Starting ThreatHarvester for target: {}", args.target);

    // 3. Initialize Sources
    let mut sources: Vec<Box<dyn crate::sources::ThreatSource>> = Vec::new();
    
    // Always add open sources
    sources.push(Box::new(crate::sources::ThreatFox::new()));
    sources.push(Box::new(crate::sources::URLhaus::new()));
    
    // Add API key dependent sources
    if let Some(otx) = crate::sources::AlienVaultOTX::new() {
        sources.push(Box::new(otx));
    } else {
        warn!("AlienVault OTX skipped: OTX_API_KEY not found in environment.");
    }

    if sources.is_empty() {
        error!("No threat sources available! Check your configuration.");
        return Ok(());
    }

    let engine = crate::engine::Engine::new(sources);

    let config = crate::models::QueryConfig {
        target_name: args.target.clone(),
        target_type: match args.type_.to_uppercase().as_str() {
            "ACTOR" => crate::models::ThreatEntity::Actor,
            "CAMPAIGN" => crate::models::ThreatEntity::Campaign,
            _ => crate::models::ThreatEntity::MalwareFamily,
        },
        lookback_days: args.days,
    };

    match engine.run(config).await {
        Ok(indicators) => {
            if args.output.to_lowercase() == "json" {
                println!("{}", serde_json::to_string_pretty(&indicators)?);
            } else {
                // CSV Output
                println!("value,type,source,confidence,first_seen");
                for ind in indicators {
                    // Simple CSV escaping
                    let clean_value = ind.value.replace(",", " ");
                    let clean_source = ind.source.replace(",", " ");
                    let first_seen = ind.first_seen.as_deref().unwrap_or("");
                    println!("{},{:?},{},{},{}", 
                        clean_value, 
                        ind.indicator_type, 
                        clean_source, 
                        ind.confidence_level,
                        first_seen
                    );
                }
            }
        }
        Err(e) => {
            error!("Application error: {}", e);
        }
    }
    
    Ok(())
}
