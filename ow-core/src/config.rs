use std::{
    collections::HashSet,
    fs,
    path::{Path, PathBuf},
};

#[derive(Clone, Debug)]
pub struct Config {
    pub socket_path: PathBuf,
    pub state_path: PathBuf,
    pub lan_interface: Option<String>,
    pub allowed_uids: Vec<u32>,
    pub allowed_gids: Vec<u32>,
    pub max_request_bytes: usize,
    pub requests_per_second: u32,
    pub rate_limit_burst: u32,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            socket_path: PathBuf::from("/run/ow/control.sock"),
            state_path: PathBuf::from("/var/lib/ow/state.json"),
            lan_interface: None,
            allowed_uids: Vec::new(),
            allowed_gids: Vec::new(),
            max_request_bytes: 16 * 1024,
            requests_per_second: 10,
            rate_limit_burst: 20,
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, String> {
        let contents = fs::read_to_string(path)
            .map_err(|error| format!("cannot read config {}: {error}", path.display()))?;
        Self::parse(&contents)
    }

    pub fn parse(contents: &str) -> Result<Self, String> {
        let mut config = Self::default();
        let mut seen = HashSet::new();

        for (index, raw_line) in contents.lines().enumerate() {
            let line_number = index + 1;
            let line = strip_comment(raw_line).trim();
            
            if line.is_empty() {
                continue;
            }
            
            let (key, value) = line
                .split_once('=')
                .ok_or_else(|| format!("config line {line_number}: expected key = value"))?;
            let key = key.trim();
            let value = value.trim();
            
            if !seen.insert(key.to_owned()) {
                return Err(format!("config line {line_number}: duplicate key {key:?}"));
            }

            let error = |message: String| format!("config line {line_number}: {message}");
            match key {
                "socket_path" | "state_path" => {
                    let parsed: String = serde_json::from_str(value)
                        .map_err(|_| error(format!("{key} must be a quoted string")))?;
                    
                        if parsed.is_empty() || !Path::new(&parsed).is_absolute() {
                        return Err(error(format!("{key} must be a non-empty absolute path")));
                    }
                    
                    let parsed = PathBuf::from(parsed);
                    if key == "socket_path" {
                        config.socket_path = parsed;
                    } else {
                        config.state_path = parsed;
                    }
                }
                "lan_interface" => {
                    let interface: String = serde_json::from_str(value)
                        .map_err(|_| error("lan_interface must be a quoted string".to_owned()))?;
                    validate_interface_name(&interface).map_err(&error)?;
                    config.lan_interface = Some(interface);
                }
                "allowed_uids" => {
                    config.allowed_uids = parse_id_list(value)
                        .map_err(|message| error(format!("allowed_uids {message}")))?;
                }
                "allowed_gids" => {
                    config.allowed_gids = parse_id_list(value)
                        .map_err(|message| error(format!("allowed_gids {message}")))?;
                }
                "max_request_bytes" => {
                    config.max_request_bytes = value
                        .parse()
                        .map_err(|_| error("max_request_bytes must be an integer".to_owned()))?;
                    if !(256..=1_048_576).contains(&config.max_request_bytes) {
                        return Err(error(
                            "max_request_bytes must be between 256 and 1048576".to_owned(),
                        ));
                    }
                }
                "requests_per_second" => {
                    config.requests_per_second = value
                        .parse()
                        .map_err(|_| error("requests_per_second must be an integer".to_owned()))?;
                    if !(1..=1000).contains(&config.requests_per_second) {
                        return Err(error(
                            "requests_per_second must be between 1 and 1000".to_owned(),
                        ));
                    }
                }
                "rate_limit_burst" => {
                    config.rate_limit_burst = value
                        .parse()
                        .map_err(|_| error("rate_limit_burst must be an integer".to_owned()))?;
                    if !(1..=5000).contains(&config.rate_limit_burst) {
                        return Err(error(
                            "rate_limit_burst must be between 1 and 5000".to_owned(),
                        ));
                    }
                }
                _ => return Err(error(format!("unknown key {key:?}"))),
            }
        }

        if config.allowed_uids.is_empty() && config.allowed_gids.is_empty() {
            return Err(
                "at least one of allowed_uids or allowed_gids must be non-empty".to_owned(),
            );
        }
        Ok(config)
    }
}

pub fn validate_interface_name(interface: &str) -> Result<(), String> {
    if interface.is_empty()
        || interface.len() > 15
        || !interface
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
        || interface == "."
        || interface == ".."
    {
        return Err(
            "lan_interface must be a valid Linux interface name (1-15 safe ASCII characters)"
                .to_owned(),
        );
    }

    Ok(())
}

fn parse_id_list(value: &str) -> Result<Vec<u32>, String> {
    let values: Vec<u32> = serde_json::from_str(value)
        .map_err(|_| "must be an array of unsigned integer IDs".to_owned())?;
    if values.len() > 4096 {
        return Err("must contain at most 4096 IDs".to_owned());
    }
    
    let mut unique = HashSet::new();
    if values.iter().any(|value| !unique.insert(*value)) {
        return Err("must not contain duplicate IDs".to_owned());
    }
    
    Ok(values)
}

fn strip_comment(line: &str) -> &str {
    let mut quoted = false;
    let mut escaped = false;
    for (index, character) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        
        match character {
            '\\' if quoted => escaped = true,
            '"' => quoted = !quoted,
            '#' if !quoted => return &line[..index],
            _ => {}
        }
    }
    line
}

#[cfg(test)]
mod tests {
    use super::Config;

    #[test]
    fn parses_allowlists_and_limits() {
        let config = Config::parse(
            r#"
                socket_path = "/tmp/ow/control.sock"
                state_path = "/tmp/ow/state.json"
                lan_interface = "enp3s0"
                allowed_uids = [1000]
                allowed_gids = [1001, 1002]
                max_request_bytes = 2048
                requests_per_second = 8
                rate_limit_burst = 16
            "#,
        )
        .unwrap();

        assert_eq!(config.socket_path.to_string_lossy(), "/tmp/ow/control.sock");
        assert_eq!(config.state_path.to_string_lossy(), "/tmp/ow/state.json");
        assert_eq!(config.lan_interface.as_deref(), Some("enp3s0"));
        assert_eq!(config.allowed_uids, [1000]);
        assert_eq!(config.allowed_gids, [1001, 1002]);
        assert_eq!(config.max_request_bytes, 2048);
        assert_eq!(config.requests_per_second, 8);
        assert_eq!(config.rate_limit_burst, 16);
    }

    #[test]
    fn rejects_unknown_keys_duplicates_and_empty_allowlists() {
        assert!(Config::parse("allowed_uids = [1]\nother = true").is_err());
        assert!(Config::parse("allowed_uids = [1]\nallowed_uids = [2]").is_err());
        assert!(Config::parse("allowed_uids = []\nallowed_gids = []").is_err());
    }

    #[test]
    fn comments_inside_quoted_paths_are_preserved() {
        let config =
            Config::parse("socket_path = \"/tmp/ow#control.sock\" # comment\nallowed_uids = [1]")
                .unwrap();
        assert_eq!(config.socket_path.to_string_lossy(), "/tmp/ow#control.sock");
    }
}
