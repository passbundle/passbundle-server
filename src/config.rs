use std::{
    collections::HashMap,
    env::consts::EXE_SUFFIX,
    fmt,
    process::exit,
    sync::{
        LazyLock, RwLock,
        atomic::{AtomicBool, Ordering},
    },
};

use job_scheduler_ng::Schedule;
use reqwest::Url;
use serde::de::{self, Deserialize, Deserializer, MapAccess, Visitor};

use crate::{
    error::Error,
    storage,
    util::{
        FeatureFlagFilter, get_active_web_release, get_env, get_env_bool, is_valid_email,
        parse_experimental_client_feature_flags,
    },
};

static CONFIG_FILE: LazyLock<String> = LazyLock::new(|| {
    let data_folder = get_env("DATA_FOLDER").unwrap_or_else(|| String::from("data"));
    get_env("CONFIG_FILE").unwrap_or_else(|| storage::join_path(&data_folder, "config.json"))
});

static CONFIG_FILE_PARENT_DIR: LazyLock<String> =
    LazyLock::new(|| storage::parent(&CONFIG_FILE).unwrap_or_else(|| "data".to_owned()));

static CONFIG_FILENAME: LazyLock<String> =
    LazyLock::new(|| storage::file_name(&CONFIG_FILE).unwrap_or_else(|| "config.json".to_owned()));

pub static SKIP_CONFIG_VALIDATION: AtomicBool = AtomicBool::new(false);

pub static CONFIG: LazyLock<Config> = LazyLock::new(|| {
    std::thread::spawn(|| {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap_or_else(|e| {
            println!("Error loading config:\n  {e:?}\n");
            exit(12)
        });

        rt.block_on(Config::load()).unwrap_or_else(|e| {
            println!("Error loading config:\n  {e:?}\n");
            exit(12)
        })
    })
    .join()
    .unwrap_or_else(|e| {
        println!("Error loading config:\n  {e:?}\n");
        exit(12)
    })
});

pub type Pass = String;

macro_rules! make_config {
    // Support string print
    ( @supportstr $name:ident, $value:expr, Pass, option ) => { serde_json::to_value(&$value.as_ref().map(|_| String::from("***"))).unwrap() }; // Optional pass, we map to an Option<String> with "***"
    ( @supportstr $name:ident, $value:expr, Pass, $none_action:ident ) => { "***".into() }; // Required pass, we return "***"
    ( @supportstr $name:ident, $value:expr, $ty:ty, option ) => { serde_json::to_value(&$value).unwrap() }; // Optional other or string, we convert to json
    ( @supportstr $name:ident, $value:expr, String, $none_action:ident ) => { $value.as_str().into() }; // Required string value, we convert to json
    ( @supportstr $name:ident, $value:expr, $ty:ty, $none_action:ident ) => { ($value).into() }; // Required other value, we return as is or convert to json

    // Group or empty string
    ( @show ) => { "" };
    ( @show $lit:literal ) => { $lit };

    // Wrap the optionals in an Option type
    ( @type $ty:ty, option) => { Option<$ty> };
    ( @type $ty:ty, $id:ident) => { $ty };

    // Generate the values depending on none_action
    ( @build $value:expr, $config:expr, option, ) => { $value };
    ( @build $value:expr, $config:expr, def, $default:expr ) => { $value.unwrap_or($default) };
    ( @build $value:expr, $config:expr, auto, $default_fn:expr ) => {{
        match $value {
            Some(v) => v,
            None => {
                let f: &dyn Fn(&ConfigItems) -> _ = &$default_fn;
                f($config)
            }
        }
    }};
    ( @build $value:expr, $config:expr, generated, $default_fn:expr ) => {{
        let f: &dyn Fn(&ConfigItems) -> _ = &$default_fn;
        f($config)
    }};

    ( @getenv $name:expr, bool ) => { get_env_bool($name) };
    ( @getenv $name:expr, $ty:ident ) => { get_env($name) };

    ($(
        $(#[doc = $groupdoc:literal])?
        $group:ident $(: $group_enabled:ident)? {
        $(
            $(#[doc = $doc:literal])+
            $name:ident : $ty:ident, $editable:literal, $none_action:ident $(, $default:expr)?;
        )+},
    )+) => {
        pub struct Config { inner: RwLock<Inner> }

        struct Inner {
            rocket_shutdown_handle: Option<rocket::Shutdown>,

            templates: Handlebars<'static>,
            config: ConfigItems,

            _env: ConfigBuilder,
            _usr: ConfigBuilder,

            _overrides: Vec<&'static str>,
            _config_file_status: ConfigFileStatus,
        }

        // Custom Deserialize for ConfigBuilder, mainly based upon https://serde.rs/deserialize-struct.html
        // This deserialize doesn't care if there are keys missing, or if there are duplicate keys
        // In case of duplicate keys (which should never be possible unless manually edited), the last value is used!
        // Main reason for this is removing the `visit_seq` function, which causes a lot of code generation not needed or used for this struct.
        impl<'de> Deserialize<'de> for ConfigBuilder {
            fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
            where
                D: Deserializer<'de>,
            {
                const FIELDS: &[&str] = &[
                $($(
                    stringify!($name),
                )+)+
                ];

                #[allow(non_camel_case_types)]
                enum Field {
                $($(
                    $name,
                )+)+
                    __ignore,
                }

                impl<'de> Deserialize<'de> for Field {
                    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
                    where
                        D: Deserializer<'de>,
                    {
                        struct FieldVisitor;

                        impl Visitor<'_> for FieldVisitor {
                            type Value = Field;

                            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                                formatter.write_str("ConfigBuilder field identifier")
                            }

                            #[inline]
                            fn visit_str<E>(self, value: &str) -> Result<Field, E>
                            where
                                E: de::Error,
                            {
                                match value {
                                $($(
                                    stringify!($name) => Ok(Field::$name),
                                )+)+
                                    _ => Ok(Field::__ignore),
                                }
                            }
                        }

                        deserializer.deserialize_identifier(FieldVisitor)
                    }
                }

                struct ConfigBuilderVisitor;

                impl<'de> Visitor<'de> for ConfigBuilderVisitor {
                    type Value = ConfigBuilder;

                    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                        formatter.write_str("struct ConfigBuilder")
                    }

                    #[inline]
                    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
                    where
                        A: MapAccess<'de>,
                    {
                        let mut builder = ConfigBuilder::default();
                        while let Some(key) = map.next_key()? {
                            match key {
                            $($(
                                Field::$name => {
                                    if builder.$name.is_some() {
                                        return Err(de::Error::duplicate_field(stringify!($name)));
                                    }
                                    builder.$name = map.next_value()?;
                                }
                            )+)+
                                Field::__ignore => {
                                    let _ = map.next_value::<de::IgnoredAny>()?;
                                }
                            }
                        }
                        Ok(builder)
                    }
                }

                deserializer.deserialize_struct("ConfigBuilder", FIELDS, ConfigBuilderVisitor)
            }
        }

        #[derive(Clone, Default, Serialize)]
        pub struct ConfigBuilder {
            $($(
                #[serde(skip_serializing_if = "Option::is_none")]
                $name: Option<$ty>,
            )+)+
        }

        impl ConfigBuilder {
            fn from_env() -> Self {
                let env_file = get_env("ENV_FILE").unwrap_or_else(|| String::from(".env"));
                match dotenvy::from_path(&env_file) {
                    Ok(_) => {
                        println!("[INFO] Using environment file `{env_file}` for configuration.\n");
                    },
                    Err(e) => match e {
                        dotenvy::Error::LineParse(msg, pos) => {
                            println!("[ERROR] Failed parsing environment file: `{env_file}`\nNear {msg:?} on position {pos}\nPlease fix and restart!\n");
                            exit(255);
                        },
                        dotenvy::Error::Io(ioerr) => match ioerr.kind() {
                            std::io::ErrorKind::NotFound => {
                                // Only exit if this environment variable is set, but the file was not found.
                                // This prevents incorrectly configured environments.
                                if let Some(env_file) = get_env::<String>("ENV_FILE") {
                                    println!("[ERROR] The configured ENV_FILE `{env_file}` was not found!\n");
                                    exit(255);
                                }
                            },
                            std::io::ErrorKind::PermissionDenied => {
                                println!("[ERROR] Permission denied while trying to read environment file `{env_file}`!\n");
                                exit(255);
                            },
                            _ => {
                                println!("[ERROR] Reading environment file `{env_file}` failed:\n{ioerr:?}\n");
                                exit(255);
                            }
                        },
                        _ => {
                            println!("[ERROR] Reading environment file `{env_file}` failed:\n{e:?}\n");
                            exit(255);
                        }
                    }
                };

                let mut builder = ConfigBuilder::default();
                $($(
                    builder.$name = make_config! { @getenv pastey::paste!(stringify!([<$name:upper>])), $ty };
                )+)+

                builder
            }

            async fn from_file() -> Result<Option<Self>, Error> {
                let operator = storage::operator_for_path(&CONFIG_FILE_PARENT_DIR)?;
                let config_bytes = match operator.read(&CONFIG_FILENAME).await {
                    Ok(bytes) => bytes,
                    // No config file is fine, should not return any error
                    Err(e) if e.kind() == opendal::ErrorKind::NotFound => return Ok(None),
                    // Any other error might be an issue and should be passed back to the caller
                    Err(e) => return Err(e.into()),
                };
                let builder = serde_json::from_slice(&config_bytes.to_vec())?;
                println!("[INFO] Using saved config from `{}` for configuration.\n", *CONFIG_FILE);
                Ok(Some(builder))
            }

            fn clear_non_editable(&mut self) {
                $($(
                    if !$editable {
                        self.$name = None;
                    }
                )+)+
            }

            /// Merges the values of both builders into a new builder.
            /// If both have the same element, `other` wins.
            fn merge(&self, other: &Self, show_overrides: bool, overrides: &mut Vec<&str>) -> Self {
                let mut builder = self.clone();
                $($(
                    if let v @Some(_) = &other.$name {
                        builder.$name = v.clone();

                        if self.$name.is_some() {
                            overrides.push(pastey::paste!(stringify!([<$name:upper>])));
                        }
                    }
                )+)+

                if show_overrides && !overrides.is_empty() {
                    // We can't use warn! here because logging isn't setup yet.
                    println!("[WARNING] The following environment variables are being overridden by the config.json file.");
                    println!("[WARNING] Please use the admin panel to make changes to them:");
                    println!("[WARNING] {}\n", overrides.join(", "));
                }

                builder
            }

            fn build(&self) -> ConfigItems {
                let mut config = ConfigItems::default();
                let _domain_set = self.domain.is_some();
                $($(
                    config.$name = make_config! { @build self.$name.clone(), &config, $none_action, $($default)? };
                )+)+
                config.domain_set = _domain_set;
                // Keykeeper: whether the server's operator chose the client IP header.
                config._ip_header_set = self.ip_header.is_some();
                hosted_defaults(&mut config, self);

                config.domain = config.domain.trim_end_matches('/').to_string();

                config.signups_domains_whitelist = config.signups_domains_whitelist.trim().to_lowercase();
                config.org_creation_users = config.org_creation_users.trim().to_lowercase();


                // Copy the values from the deprecated flags to the new ones
                if config.http_request_block_regex.is_none() {
                    config.http_request_block_regex = config.icon_blacklist_regex.clone();
                }

                config
            }
        }

        #[derive(Clone, Default)]
        struct ConfigItems { $($( $name: make_config! {@type $ty, $none_action}, )+)+ }

        #[derive(Serialize)]
        struct ElementDoc {
            name: &'static str,
            description: &'static str,
        }

        #[derive(Serialize)]
        struct ElementData {
            editable: bool,
            name: &'static str,
            value: serde_json::Value,
            default: serde_json::Value,
            #[serde(rename = "type")]
            r#type: &'static str,
            doc: ElementDoc,
            overridden: bool,
        }

        #[derive(Serialize)]
        pub struct GroupData {
            group: &'static str,
            grouptoggle: &'static str,
            groupdoc: &'static str,
            elements: Vec<ElementData>,
        }

        #[allow(unused)]
        impl Config {
            $($(
                $(#[doc = $doc])+
                pub fn $name(&self) -> make_config! {@type $ty, $none_action} {
                    self.inner.read().unwrap().config.$name.clone()
                }
            )+)+

            pub fn prepare_json(&self) -> serde_json::Value {
                fn get_form_type(rust_type: &'static str) -> &'static str {
                    match rust_type {
                        "Pass" => "password",
                        "String" => "text",
                        "bool" => "checkbox",
                        _ => "number"
                    }
                }

                fn get_doc(doc_str: &'static str) -> ElementDoc {
                    let mut split = doc_str.split("|>").map(str::trim);
                    ElementDoc {
                        name: split.next().unwrap_or_default(),
                        description: split.next().unwrap_or_default(),
                    }
                }

                let (def, cfg, overridden) = {
                    // Lock the inner as short as possible and clone what is needed to prevent deadlocks
                    let inner = &self.inner.read().unwrap();
                    (inner._env.build(), inner.config.clone(), inner._overrides.clone())
                };

                let data: Vec<GroupData> = vec![
                $( // This repetition is for each group
                    GroupData {
                        group: stringify!($group),
                        grouptoggle: stringify!($($group_enabled)?),
                        groupdoc: (make_config! { @show $($groupdoc)? }),

                        elements: vec![
                        $( // This repetition is for each element within a group
                            ElementData {
                                editable: $editable,
                                name: stringify!($name),
                                value: serde_json::to_value(&cfg.$name).unwrap_or_default(),
                                default: serde_json::to_value(&def.$name).unwrap_or_default(),
                                r#type: get_form_type(stringify!($ty)),
                                doc: get_doc(concat!($($doc),+)),
                                overridden: overridden.contains(&pastey::paste!(stringify!([<$name:upper>]))),
                            },
                        )+], // End of elements repetition
                    },
                )+]; // End of groups repetition
                serde_json::to_value(data).unwrap()
            }

            pub fn get_support_json(&self) -> serde_json::Value {
                /// We map over the string and remove all alphanumeric, _ and - characters.
                /// This is the fastest way (within micro-seconds) instead of using a regex (which takes mili-seconds)
                fn privacy_mask(value: &str) -> String {
                    let mut n: u16 = 0;
                    let mut colon_match = false;
                    value
                        .chars()
                        .map(|c| {
                            n += 1;
                            match c {
                                ':' if n <= 11 => {
                                    colon_match = true;
                                    c
                                }
                                '/' if n <= 13 && colon_match => c,
                                ',' => c,
                                _ => '*',
                            }
                        })
                        .collect::<String>()
                }

                // Define which config keys need to be masked.
                // Pass types will always be masked and no need to put them in the list.
                // Besides Pass, only String types will be masked via privacy_mask.
                const PRIVACY_CONFIG: &[&str] = &[
                    "allowed_connect_src",
                    "allowed_iframe_ancestors",
                    "database_url",
                    "domain_origin",
                    "domain_path",
                    "domain",
                    "duo_ikey",
                    "duo_host",
                    "helo_name",
                    "org_creation_users",
                    "signups_domains_whitelist",
                    "_smtp_img_src",
                    "smtp_from_name",
                    "smtp_from",
                    "smtp_host",
                    "smtp_username",
                    "sso_authority",
                    "sso_callback_path",
                    "sso_client_id",
                    "yubico_client_id",
                    "yubico_server",
                ];

                let cfg = {
                    // Lock the inner as short as possible and clone what is needed to prevent deadlocks
                    let inner = &self.inner.read().unwrap();
                    inner.config.clone()
                };

                serde_json::Value::Object({
                    let mut json = serde_json::Map::new();
                    $($(
                        json.insert(String::from(stringify!($name)), make_config! { @supportstr $name, cfg.$name, $ty, $none_action });
                    )+)+;
                    // Loop through all privacy sensitive keys and mask them
                    for mask_key in PRIVACY_CONFIG {
                        if let Some(value) = json.get_mut(*mask_key) {
                            if let Some(s) = value.as_str() {
                                *value = privacy_mask(s).into();
                            }
                        }
                    }
                    json
                })
            }

            pub fn get_overrides(&self) -> Vec<&'static str> {
                let overrides = {
                    let inner = &self.inner.read().unwrap();
                    inner._overrides.clone()
                };
                overrides
            }

            pub fn get_config_file_status(&self) -> ConfigFileStatus {
                self.inner.read().unwrap()._config_file_status
            }
        }
    };
}

//STRUCTURE:
// /// Short description (without this they won't appear on the list)
// group {
//   /// Friendly Name |> Description (Optional)
//   name: type, is_editable, action, <default_value (Optional)>
// }
//
// Where action applied when the value wasn't provided and can be:
//  def:       Use a default value
//  auto:      Value is auto generated based on other values
//  option:    Value is optional
//  generated: Value is always autogenerated and it's original value ignored
make_config! {
    folders {
        ///  Data folder |> Main data folder
        data_folder:            String, false,  def,    "data".to_owned();
        /// Database URL
        database_url:           String, false,  auto,   |c| format!("sqlite://{}", storage::join_path(&c.data_folder, "db.sqlite3"));
        /// Icon cache folder
        icon_cache_folder:      String, false,  auto,   |c| storage::join_path(&c.data_folder, "icon_cache");
        /// Attachments folder
        attachments_folder:     String, false,  auto,   |c| storage::join_path(&c.data_folder, "attachments");
        /// Sends folder
        sends_folder:           String, false,  auto,   |c| storage::join_path(&c.data_folder, "sends");
        /// Temp folder |> Used for storing temporary file uploads
        tmp_folder:             String, false,  auto,   |c| storage::join_path(&c.data_folder, "tmp");
        /// Templates folder
        templates_folder:       String, false,  auto,   |c| storage::join_path(&c.data_folder, "templates");
        /// Session JWT key
        rsa_key_filename:       String, false,  auto,   |c| storage::join_path(&c.data_folder, "rsa_key");
        /// Server secret file |> PassBundle: the file with the server's secret, 32 random bytes as one line of base64, from which it derives the key that signs its tokens and the keys that seal the secrets organizations give it (DESIGN.md, "The server's secret"). Made on the first start, beside the RSA key unless set. Keep it with rsa_key.pem and apart from the database's backups; servers that share a database share this file too
        server_secret_filename: String, false,  auto,   |c| storage::join_path(&storage::parent(&c.rsa_key_filename).unwrap_or_else(|| c.data_folder.clone()), "server_secret.key");
        /// Recovery helpers' seal key |> A separate file outside DATA_FOLDER and its backups, readable only by this server's user. Keep a copy offline apart from those backups. Leave unset to turn helpers off.
        recovery_seal_key_file: String, false, option;
        /// Recovery helpers' seal key was replaced |> Set to true for one start after replacing RECOVERY_SEAL_KEY_FILE on purpose, when the old file is lost for good: that start clears the helpers' halves the new key can't open, and each person makes new ones at their next unlock. Without it, a seal key that doesn't open what's stored turns helpers off and changes nothing. Remove it after that start.
        recovery_seal_key_replaced: bool, false, def, false;
        /// Web vault folder
        web_vault_folder:       String, false,  def,    "web-vault/".to_owned();
        /// IP location database |> PassBundle: an IP-to-location database file on this server's disk, in the MaxMind DB format (DB-IP's free IP to City Lite or IP to Country Lite), for showing roughly where a sign-in comes from. Without the file, no location is shown. Nothing is ever sent to another service. Replace it by moving a new file into place (tools/update-ip-location.sh).
        ip_location_database:   String, false,  auto,   |c| storage::join_path(&c.data_folder, "ip-location.mmdb");
    },
    ws {
        /// Enable websocket notifications
        enable_websocket:       bool,   false,  def,    true;
    },
    push {
        /// Enable push notifications
        push_enabled:           bool,   false,  def,    false;
        /// Push relay uri
        push_relay_uri:         String, false,  def,    "https://push.bitwarden.com".to_owned();
        /// Push identity uri
        push_identity_uri:      String, false,  def,    "https://identity.bitwarden.com".to_owned();
        /// Installation id |> The installation id from https://bitwarden.com/host
        push_installation_id:   Pass,   false,  def,    String::new();
        /// Installation key |> The installation key from https://bitwarden.com/host
        push_installation_key:  Pass,   false,  def,    String::new();
    },
    unified_push {
        /// Push to phones |> PassBundle: whether the server tells phones with a UnifiedPush distributor (ntfy, for example) that a sign-in is waiting, so they prompt while PassBundle is closed (DESIGN.md, "Push to phones"). A message says only that, encrypted to the phone's keys. Set only in the environment.
        unified_push_enabled:   bool,   false,  def,    true;
        /// Push hosts |> PassBundle: the host names the server may send push to, separated by commas (ntfy.sh, push.example.com). Empty, the default, is any public host. Private and loopback addresses are never reached. Set only in the environment.
        unified_push_allowed_hosts: String, false, def, String::new();
        /// Push to private addresses (tests only) |> PassBundle: for tests only. Lets push reach loopback and private addresses (never link-local or cloud metadata ones). The server won't start with it on a public DOMAIN. Leave it off.
        unified_push_test_only_allow_private_addresses: bool, false, def, false;
        /// Certificate authority for push (tests only) |> PassBundle: for tests only, with UNIFIED_PUSH_TEST_ONLY_ALLOW_PRIVATE_ADDRESSES: a PEM file whose certificate authorities push trusts instead of the system's. Leave it unset.
        unified_push_test_only_ca_file: String, false, option;
    },
    jobs {
        /// Job scheduler poll interval |> How often the job scheduler thread checks for jobs to run.
        /// Set to 0 to globally disable scheduled jobs.
        job_poll_interval_ms:   u32,    false,  def,    30_000;
        /// Send purge schedule |> Cron schedule of the job that checks for Sends past their deletion date.
        /// Defaults to hourly. Set blank to disable this job.
        send_purge_schedule:    String, false,  def,    "0 5 * * * *".to_owned();
        /// Trash purge schedule |> Cron schedule of the job that checks for trashed items to delete permanently.
        /// Defaults to daily. Set blank to disable this job.
        trash_purge_schedule:   String, false,  def,    "0 5 0 * * *".to_owned();
        /// Incomplete 2FA login schedule |> Cron schedule of the job that checks for incomplete 2FA logins.
        /// Defaults to once every minute. Set blank to disable this job.
        incomplete_2fa_schedule: String, false,  def,   "30 * * * * *".to_owned();
        /// Emergency notification reminder schedule |> Cron schedule of the job that sends expiration reminders to emergency access grantors.
        /// Defaults to hourly. (3 minutes after the hour) Set blank to disable this job.
        emergency_notification_reminder_schedule:   String, false,  def,    "0 3 * * * *".to_owned();
        /// Emergency request timeout schedule |> Cron schedule of the job that grants emergency access requests that have met the required wait time.
        /// Defaults to hourly. (7 minutes after the hour) Set blank to disable this job.
        emergency_request_timeout_schedule:   String, false,  def,    "0 7 * * * *".to_owned();
        /// Event cleanup schedule |> Cron schedule of the job that cleans old events from the event table.
        /// Defaults to daily. Set blank to disable this job.
        event_cleanup_schedule:   String, false,  def,    "0 10 0 * * *".to_owned();
        /// Auth Request cleanup schedule |> Cron schedule of the job that cleans old auth requests from the auth request.
        /// Defaults to every minute. Set blank to disable this job.
        auth_request_purge_schedule:   String, false,  def,    "30 * * * * *".to_owned();
        /// Duo Auth context cleanup schedule |> Cron schedule of the job that cleans expired Duo contexts from the database. Does nothing if Duo MFA is disabled.
        /// Defaults to once every minute. Set blank to disable this job.
        duo_context_purge_schedule:   String, false,  def,    "30 * * * * *".to_owned();
        /// Purge incomplete SSO auth. |> Cron schedule of the job that cleans leftover auth in db due to incomplete SSO login.
        /// Defaults to daily. Set blank to disable this job.
        purge_incomplete_sso_auth: String, false,  def,   "0 20 0 * * *".to_owned();
        /// Unfinished uploads schedule |> PassBundle: cron schedule of the job that deletes the record of each attachment whose upload began more than a day ago and whose file never came, after it checks that storage doesn't have it. Defaults to daily (00:45). Set blank to disable this job.
        unfinished_uploads_schedule: String, false, def, "0 45 0 * * *".to_owned();
        /// MSP clients' seats schedule |> PassBundle: cron schedule of the job that records how many seats each MSP client has, once a day, for the MSP console's Seats section. The reading counts for the UTC day it's taken on, so the default takes it near the day's end (23:55 UTC). Set blank to disable this job.
        msp_seats_schedule:     String, false,  def,    "0 55 23 * * *".to_owned();
        /// Plans' clock schedule |> PassBundle: cron schedule of the job that gives a trial to organizations and MSPs with no plan, tells people to sync when a plan's state changes by the clock, and sends owners the reminders: a trial ending in 7 days and in 1 day, and a renewing plan whose grace ends in 3 days or has ended. Each goes once. Only where plans are enforced. Set blank to disable this job.
        plan_reminders_schedule: String, false, def,    "0 20 * * * *".to_owned();
        /// Account recovery schedule |> PassBundle: cron schedule of the job that moves requests to get back into an account: a reminder a day before a wait ends; deleting an account, or turning Strict or its passkey tick off, once its 7 days have passed; saving a new master password set from a device that still unlocks, once its wait has; ending requests nobody went on with; applying organizations' Strict policies to members who joined since; and deleting sign-ins from the sign-in history after 90 days. Defaults to every minute. Set blank to disable this job, and then none of those happen.
        recovery_schedule:      String, false,  def,    "45 * * * * *".to_owned();
        /// Billing look schedule |> PassBundle: cron schedule of the job that asks the payment provider again about the plans it set: each one whose last answer is a day old, each whose paid-through date has passed since, and each a webhook asked about whose look got no answer. It also clears webhooks' ids after 35 days. Runs only where PLANS_ENFORCED and BILLING_PROVIDER are both set. Defaults to hourly. Set blank to disable this job.
        billing_look_schedule:  String, false,  def,    "0 25 * * * *".to_owned();
        /// Billing invoice schedule |> PassBundle: cron schedule of the job that bills MSPs' pools and Business organizations with no MSP by the day, after each month: for the month just ended, each one's seat-days, prorated over the month's days, at the price for its tier, invoiced once through the payment provider to the card on file. Runs only where PLANS_ENFORCED and BILLING_PROVIDER are both set, and needs a seat's prices in the environment (BILLING_SEAT_PRICES_MSP and BILLING_SEAT_PRICES_BUSINESS). Defaults to hourly; each month is invoiced once, on the first run after it ends, and a run the provider couldn't answer is tried again on the next. Set blank to turn billing by the day off: then Business and MSPs' pools can't put a card on file with Stripe.
        billing_invoice_schedule: String, false, def,  "0 35 * * * *".to_owned();
    },

    /// General settings
    settings {
        /// Domain URL |> This needs to be set to the URL used to access the server, including 'http[s]://'
        /// and port, if it's different than the default. Some server functions don't work correctly without this value
        domain:                 String, false,  def,    "http://localhost".to_owned();
        /// Domain Set |> Indicates if the domain is set by the admin. Otherwise the default will be used.
        domain_set:             bool,   false,  def,    false;
        /// Domain origin |> Domain URL origin (in https://example.com:8443/path, https://example.com:8443 is the origin)
        domain_origin:          String, false,  auto,   |c| extract_url_origin(&c.domain);
        /// Domain path |> Domain URL path (in https://example.com:8443/path, /path is the path)
        domain_path:            String, false,  auto,   |c| extract_url_path(&c.domain);
        /// Domain is public |> PassBundle: whether DOMAIN names a host on the public internet (a global IP address, or a name that isn't localhost, a single label, or reserved for local networks or testing)
        _domain_public:         bool,   false,  generated, |c| domain_is_public(&c.domain);
        /// Domain is public https |> PassBundle: DOMAIN is a public host over https, as the hosted service is. Settings left unset there get safer defaults (DESIGN.md, "Defaults on a public server")
        _domain_public_https:   bool,   false,  generated, |c| c._domain_public && c.domain.to_ascii_lowercase().starts_with("https://");
        /// Enable web vault
        web_vault_enabled:      bool,   false,  def,    true;

        /// Allow Sends |> Controls whether users are allowed to create Bitwarden Sends.
        /// This setting applies globally to all users. To control this on a per-org basis instead, use the "Disable Send" org policy.
        sends_allowed:          bool,   true,   def,    true;

        /// Fill Assist Rules URL |> HTTPS URL for the server-wide Fill Assist rules feed base directory. PassBundle: empty by default, which keeps Fill Assist off; set only in the environment
        fill_assist_rules_url: String, false, def, String::new();
        /// Site rules feed |> PassBundle: whose signed site rules the server mirrors for the extension's autofill (DESIGN.md, "Fill rules for everyone"). `passbundle`, the default, is PassBundle's own feed (https://rules.passbundle.com/); your own feed's address, https (or http to this machine only), with its key in SITE_RULES_FEED_KEY; or `none`. Checked every 6 hours. Set only in the environment
        site_rules_feed: String, false, def, "passbundle".to_owned();
        /// Site rules feed key |> PassBundle: the public key the extension checks your own SITE_RULES_FEED with: a composite ML-DSA-87 and ECDSA P-384 key in base64, as PassBundle's tools/release-signing prints it. Set only in the environment
        site_rules_feed_key: String, false, def, String::new();

        /// HIBP Api Key |> HaveIBeenPwned API Key, request it here: https://haveibeenpwned.com/API/Key
        hibp_api_key:           Pass,   true,   option;

        /// Per-user attachment storage limit (KB) |> Max kilobytes of attachment storage allowed per user. When this limit is reached, the user will not be allowed to upload further attachments. PassBundle: 1048576 (1 GB) by default on a public https DOMAIN, unlimited elsewhere; -1 for no limit. Where plans are enforced there's no default: a person's attachments go by their plan, and a limit set here is the most any plan gives.
        user_attachment_limit:  i64,    true,   option;
        /// Per-organization attachment storage limit (KB) |> Max kilobytes of attachment storage allowed per org. When this limit is reached, org members will not be allowed to upload further attachments for ciphers owned by that org. PassBundle: 1048576 (1 GB) by default on a public https DOMAIN, unlimited elsewhere; -1 for no limit. Where plans are enforced there's no default: an organization's attachments go by its plan, and a limit set here is the most any plan gives.
        org_attachment_limit:   i64,    true,   option;
        /// Per-user send storage limit (KB) |> Max kilobytes of sends storage allowed per user. When this limit is reached, the user will not be allowed to upload further sends. PassBundle: 1048576 (1 GB) by default on a public https DOMAIN, unlimited elsewhere; -1 for no limit.
        user_send_limit:        i64,    true,   option;
        /// Per-organization item history limit (KB) |> PassBundle: the most an organization's item history (earlier versions of its items) may take, encrypted. Past it, an edit keeps a version only if it's 64 KB or less, as real items are, so nobody can fill it with big saves to stop a normal item's history. 1048576 (1 GB) by default.
        org_item_history_limit: i64, true, def, 1_048_576;

        /// Trash auto-delete days |> Number of days to wait before auto-deleting a trashed item.
        /// If unset or 0, trashed items are not auto-deleted. This setting applies globally, so make
        /// sure to inform all users of any changes to this setting.
        trash_auto_delete_days: u16,    true,   option;

        /// Incomplete 2FA time limit |> Number of minutes to wait before a 2FA-enabled login is
        /// considered incomplete, resulting in an email notification. An incomplete 2FA login is one
        /// where the correct master password was provided but the required 2FA step was not completed,
        /// which potentially indicates a master password compromise. Set to 0 to disable this check.
        /// This setting applies globally to all users.
        incomplete_2fa_time_limit: u16, true,   def,    3;

        /// Disable icon downloads |> Set to true to disable icon downloading in the internal icon service.
        /// This still serves existing icons from $ICON_CACHE_FOLDER, without generating any external
        /// network requests. $ICON_CACHE_TTL must also be set to 0; otherwise, the existing icons
        /// will be deleted eventually, but won't be downloaded again.
        disable_icon_download:  bool,   true,   def,    false;
        /// Allow new signups |> Controls whether new users can register. Users can be invited by the vaultwarden admin even if this is disabled
        signups_allowed:        bool,   true,   def,    true;
        /// Require email verification on signups. On new client versions, this will require verification at signup time. On older clients,
        /// this will prevent logins from succeeding until the address has been verified. PassBundle: on by default on a public https DOMAIN.
        signups_verify:         bool,   true,   def,    false;
        /// If signups require email verification, automatically re-send verification email if it hasn't been sent for a while (in seconds)
        signups_verify_resend_time: u32, true,  def,    3_600;
        /// If signups require email verification, limit how many emails are automatically sent when login is attempted (0 means no limit)
        signups_verify_resend_limit: u16, true, def,    6;
        /// Email domain whitelist |> Allow signups only from this list of comma-separated domains, even when signups are otherwise disabled
        signups_domains_whitelist: String, true, def,   String::new();
        /// Enable event logging |> Enables event logging for organizations.
        /// Keykeeper: on unless turned off. MSPs and their clients expect an event log.
        org_events_enabled:     bool,   false,  def,    true;
        /// Org creation users |> Allow org creation only by this list of comma-separated user emails.
        /// Blank or 'all' means all users can create orgs; 'none' means no users can create orgs.
        org_creation_users:     String, true,   def,    String::new();
        /// Allow creating MSPs |> PassBundle: whether users can create an MSP, which manages client organizations. Off by default on self-hosted servers.
        msp_signups_allowed:    bool,   true,   def,    false;
        /// Enforce plans |> PassBundle: whether what an account or an organization gets depends on its plan. Off, the default, everyone gets everything, as on any self-hosted server, and no plan is looked up. Set only in the environment.
        plans_enforced:         bool,   false,  def,    false;
        /// Payment provider |> PassBundle: the provider the server learns from who has paid (DESIGN.md, "Learning who has paid"). Empty, the default: no provider, so there's no webhook route, no page to pay, and no billing job, and plans are set by hand on the admin page. `stripe` is Stripe, for Premium and Families, which also needs the prices BILLING_PRICE_PREMIUM and BILLING_PRICE_FAMILIES in the environment, and, while BILLING_INVOICE_SCHEDULE isn't blank, for Business and MSPs' pools billed by the day, with a seat's prices in BILLING_SEAT_PRICES_MSP and BILLING_SEAT_PRICES_BUSINESS. `standin` is the test stand-in, which only talks to a loopback BILLING_API_BASE. Does nothing unless PLANS_ENFORCED is on. Set only in the environment. Its secrets, BILLING_API_KEY, BILLING_WEBHOOK_SECRET, and BILLING_WEBHOOK_SECRET_OLD, are read from the environment only and never shown here.
        billing_provider:       String, false,  def,    String::new();
        /// Payment provider's API address |> PassBundle: for tests only, the address the provider's adapter calls instead of the provider's own. The stand-in needs one, and it has to be a loopback address. With Stripe it's empty, for Stripe's own address, and the server won't start with it set beside a live key. Set only in the environment.
        billing_api_base:       String, false,  def,    String::new();
        /// Billing contact |> PassBundle: the email address the Plan page names for someone whose payment was returned or disputed and is being looked at, to write to if that's a mistake. Empty: it says to write to whoever runs this server. The hosted service uses hello@passbundle.com.
        billing_contact:        String, true,   def,    String::new();
        /// Plan grace (days) |> PassBundle: how many days a plan that was set to renew stays in effect past the date it was good through, while a failed payment is retried. A trial gets none. Only where plans are enforced.
        plan_grace_days:        i64,    true,   def,    7;
        /// Owners only after (days) |> PassBundle: how many days after an organization's plan stops being in effect its members can still open its shared items. After that, until it's paid for, only its own owners can (for an MSP's client, its own owners, not the MSP's staff). Nothing is deleted, and its own owners can always export it. Only where plans are enforced.
        plan_owners_only_days:  i64,    true,   def,    30;
        /// Trial (days) |> PassBundle: how many days a new organization, a new MSP's pool, and a client that leaves its MSP and never had a trial have before anything has to be paid. Nothing is asked for and nothing is billed during them. Only where plans are enforced.
        plan_trial_days:        i64,    true,   def,    60;
        /// After leaving an MSP (days) |> PassBundle: how many days a client that leaves its MSP, and had a trial already, has to make its own arrangement, from the moment it leaves, each time it leaves. One that never had a trial gets the trial's days instead. Only where plans are enforced.
        plan_left_msp_days:     i64,    true,   def,    30;
        /// Premium storage (GB) |> PassBundle: the attachments a Premium plan gives a person, in GB. Only where plans are enforced.
        plan_premium_storage_gb: i64,   true,   def,    5;
        /// Families plan people |> PassBundle: how many people a Families plan covers. Only where plans are enforced.
        plan_families_people:   i64,    true,   def,    6;
        /// Organization storage a person (GB) |> PassBundle: the attachments an organization's plan gives for each person in it, in GB, pooled across the organization. Only where plans are enforced.
        plan_org_storage_gb_per_person: i64, true, def, 1;
        /// Organization storage at least (GB) |> PassBundle: the least an organization's plan gives for attachments, in GB, however few people are in it. Only where plans are enforced.
        plan_org_storage_min_gb: i64,   true,   def,    5;
        /// Seats for an MSP's own company to be free |> PassBundle: in a month when an MSP's other clients come to this many prorated seats or more, the seats of the client it marked as its own company aren't billed, up to the cap below. 0 turns this off, and nobody can mark one. Only where plans are enforced.
        msp_own_company_seats:  i64,    true,   def,    50;
        /// Other clients' seats for each free one |> PassBundle: at most one of an MSP's own company's seats is free for every this many of its other clients' prorated seats. The rest are billed as usual. Only where plans are enforced and the number of seats above isn't 0.
        msp_own_company_ratio:  i64,    true,   def,    5;
        /// Private networks events may go to |> PassBundle: private networks, addresses, or host names that organizations may send their events to, separated by commas, each with an optional port, for a self-hosted server whose security tools share its network: 10.0.0.0/8, 192.168.1.20:6514, [fd00::5]:443, siem.corp.example:443. Loopback only when a loopback address or network is listed itself (127.0.0.1). Link-local addresses and cloud metadata services are refused anyway. Empty: public addresses only.
        event_streaming_allowed_networks: String, false, def, String::new();
        /// Microsoft Entra sign-in for Sentinel |> PassBundle: where Sentinel destinations get their tokens, set only in the environment. https://login.microsoftonline.us for Azure Government, https://login.chinacloudapi.cn for Azure in China.
        event_streaming_azure_login_url: String, false, def, "https://login.microsoftonline.com".to_owned();
        /// Token scope for Sentinel |> PassBundle: set only in the environment. https://monitor.azure.us//.default for Azure Government, https://monitor.azure.cn//.default for Azure in China.
        event_streaming_azure_scope: String, false, def, "https://monitor.azure.com//.default".to_owned();
        /// Ingestion domain for Sentinel |> PassBundle: a Sentinel destination's endpoint must end with this, set only in the environment. .ingest.monitor.azure.us for Azure Government, .ingest.monitor.azure.cn for Azure in China.
        event_streaming_azure_ingest_suffix: String, false, def, ".ingest.monitor.azure.com".to_owned();
        /// Sentinel test stand-in |> PassBundle: for tests only. Lets the three settings above name any https host, and EVENT_STREAMING_AZURE_CA_FILE be used. Leave it off.
        event_streaming_azure_test: bool, false, def, false;
        /// Certificate authorities for Sentinel |> PassBundle: for tests only, with EVENT_STREAMING_AZURE_TEST: a PEM file whose certificate authorities Sentinel's sign-in and uploads trust instead of the system's. Leave it unset.
        event_streaming_azure_ca_file: String, false, option;
        /// Allow invitations |> Controls whether users can be invited by organization admins, even when signups are otherwise disabled
        invitations_allowed:    bool,   true,   def,    true;
        /// Invitations let people in without email |> PassBundle: on a server that sends no email, whether an invitation still lets the person invited in without anyone approving them. Nothing proves they own the address, so whoever signs up with it first would get in: only for a server nobody else can reach, such as a test machine. Off, an owner or admin approves each join there. Set only in the environment.
        invite_joins_without_email: bool, false, def, false;
        /// Invitation token expiration time (in hours) |> The number of hours after which an organization invite token, emergency access invite token,
        /// email verification token and deletion request token will expire (must be at least 1)
        invitation_expiration_hours: u16, false, def, 120;
        /// Enable emergency access |> Controls whether users can enable emergency access to their accounts. This setting applies globally to all users.
        emergency_access_allowed:    bool,   true,   def,    true;
        /// Allow email change |> Controls whether users can change their email. This setting applies globally to all users.
        email_change_allowed:    bool,   true,   def,    true;
        /// Password iterations |> Number of server-side passwords hashing iterations for the password hash.
        /// The default for new users. If changed, it will be updated during login for existing users.
        password_iterations:    i32,    true,   def,    600_000;
        /// Allow password hints (ignored) |> PassBundle keeps no master password hint, whatever this says (DESIGN.md, "No master password hint (D64)").
        // Keykeeper: kept, unread, so a config.json or environment that names it still loads.
        password_hints_allowed: bool,   false,  def,    false;
        /// Show password hint (ignored) |> PassBundle keeps no master password hint, so there's none to show.
        show_password_hint:     bool,   false,  def,    false;

        /// Admin token/Argon2 PHC |> The plain text token or Argon2 PHC string used to authenticate in this very same page. Changing it here will not deauthorize the current session!
        admin_token:            Pass,   true,   option;

        /// Invitation organization name |> Name shown in the invitation emails that don't come from a specific organization
        invitation_org_name:    String, true,   def,    "PassBundle".to_owned();

        /// Events days retain |> Number of days to retain events stored in the database. If unset or 0, events are kept indefinitely.
        events_days_retain:     u16,    false,   option;
    },

    client {
        /// Control whether clients onboarding interstitials are suppressed |> post-login welcome dialogs, extension install prompts, setup extension redirects, and premium upsell modals
        client_suppress_onboarding:         bool, true,   def,    true;
    },

    /// Advanced settings
    advanced {
        /// Client IP header |> If not present, the remote IP is used.
        /// Set to the string "none" (without quotes), to disable any headers and just use the remote IP.
        /// PassBundle: set only in the environment. On a public DOMAIN the server doesn't start until it's set:
        /// CF-Connecting-IP behind Cloudflare (a tunnel included), X-Real-IP behind a reverse proxy that
        /// overwrites it with the address it got the request from, or none with nothing in front.
        ip_header:              String, false,  def,    "X-Real-IP".to_owned();
        /// Internal IP header property, used to avoid recomputing each time
        _ip_header_enabled:     bool,   false,  generated,    |c| &c.ip_header.trim().to_lowercase() != "none";
        /// Client IP header set |> PassBundle: whether IP_HEADER was set, rather than left at its default
        _ip_header_set:         bool,   false,  def,    false;
        /// Trusted proxies |> Which addresses the client IP header is accepted from. Requests from any
        /// other address use the remote IP instead, so a client can't spoof the header.
        /// Either the string "local" (the default, any non-global address, which covers a reverse proxy
        /// running on the same host or container network), the string "all" to accept it from anywhere,
        /// or a comma separated list of IPs and CIDR ranges. For a list header like X-Forwarded-For, the
        /// client IP is the rightmost address that isn't a trusted proxy, so list every proxy in the chain.
        /// PassBundle: set only in the environment. Behind a proxy, list its exact address.
        ip_header_trusted_proxies: String, false, def,    "local".to_owned();
        /// Icon service |> The predefined icon services are: internal, bitwarden, duckduckgo, google.
        /// To specify a custom icon service, set a URL template with exactly one instance of `{}`,
        /// which is replaced with the domain. For example: `https://icon.example.com/domain/{}`.
        /// `internal` refers to Vaultwarden's built-in icon fetching implementation. If an external
        /// service is set, an icon request to Vaultwarden will return an HTTP redirect to the
        /// corresponding icon at the external service.
        icon_service:           String, false,  def,    "internal".to_owned();
        /// _icon_service_url
        _icon_service_url:      String, false,  generated,    |c| generate_icon_service_url(&c.icon_service);
        /// _icon_service_csp
        _icon_service_csp:      String, false,  generated,    |c| generate_icon_service_csp(&c.icon_service, &c._icon_service_url);
        /// Icon redirect code |> The HTTP status code to use for redirects to an external icon service.
        /// The supported codes are 301 (legacy permanent), 302 (legacy temporary), 307 (temporary), and 308 (permanent).
        /// Temporary redirects are useful while testing different icon services, but once a service
        /// has been decided on, consider using permanent redirects for cacheability. The legacy codes
        /// are currently better supported by the Bitwarden clients.
        icon_redirect_code:     u16,    true,   def,    302;
        /// Positive icon cache expiry |> Number of seconds to consider that an already cached icon is fresh. After this period, the icon will be refreshed
        icon_cache_ttl:         u32,    true,   def,    2_592_000;
        /// Negative icon cache expiry |> Number of seconds before trying to download an icon that failed again.
        icon_cache_negttl:      u32,    true,   def,    259_200;
        /// Icon download timeout |> Number of seconds when to stop attempting to download an icon.
        icon_download_timeout:  u16,    true,   def,    10;

        /// [Deprecated] Icon blacklist Regex |> Use `http_request_block_regex` instead
        icon_blacklist_regex:   String, false,   option;
        /// [Deprecated] Icon blacklist non global IPs |> Use `http_request_block_non_global_ips` instead
        icon_blacklist_non_global_ips:  bool,   false,   def, true;

        /// Block HTTP domains/IPs by Regex |> Any domains or IPs that match this regex won't be fetched by the internal HTTP client.
        /// Useful to hide other servers in the local network. Check the WIKI for more details. PassBundle: set only in the environment
        http_request_block_regex:   String, false,  option;
        /// Block non global IPs |> Enabling this will cause the internal HTTP client to refuse to connect to any non global IP address.
        /// Useful to secure your internal environment: See https://en.wikipedia.org/wiki/Reserved_IP_addresses for a list of IPs which it will block.
        /// PassBundle: set only in the environment. Cloud metadata services, link-local addresses, and IPv4 written as IPv6 are refused either way.
        /// With HTTP_PROXY, HTTPS_PROXY, or ALL_PROXY set, the proxy looks up names, so these checks see only addresses written in URLs: the proxy must refuse the rest
        http_request_block_non_global_ips:  bool,   false,  auto, |c| c.icon_blacklist_non_global_ips;

        /// Disable Two-Factor remember |> Enabling this would force the users to use a second factor to login every time.
        /// Note that the checkbox would still be present, but ignored.
        disable_2fa_remember:   bool,   true,   def,    false;
        /// Two-Factor remember duration |> Number of days before a remembered Two-Factor login expires (min: 1, max: 90).
        two_factor_remember_days: i64,  true,   def,    30;

        /// Disable authenticator time drifted codes to be valid |> Enabling this only allows the current TOTP code to be valid
        /// TOTP codes of the previous and next 30 seconds will be invalid.
        authenticator_disable_time_drift: bool, true, def, false;

        /// Customize the enabled feature flags on the clients |> This is a comma separated list of feature flags to enable.
        experimental_client_feature_flags: String, false, def, String::new();

        /// New-device check |> PassBundle: an account without two-step login that signs in on a device it has never used waits until the person approves it from a device already signed in (typing the number the new device shows), or, with no such device, with a code by email. Turn it off only for a test server. Set only in the environment.
        new_device_check:       bool,   false,  def,    true;
        /// IP location credit |> PassBundle: who to credit next to each location shown, as the database's license asks (DB-IP's CC BY 4.0 by default). Empty shows none.
        ip_location_attribution: String, true,  def,    "IP Geolocation by DB-IP".to_owned();
        /// IP location credit link |> PassBundle: the link for that credit.
        ip_location_attribution_url: String, true, def, "https://db-ip.com".to_owned();

        /// Require new device emails |> When a user logs in an email is required to be sent.
        /// If sending the email fails the login attempt will fail.
        require_device_email:   bool,   true,   def,     false;

        /// Reload templates (Dev) |> When this is set to true, the templates get reloaded with every request.
        /// ONLY use this during development, as it can slow down the server
        reload_templates:       bool,   true,   def,    false;
        /// Enable extended logging
        extended_logging:       bool,   false,  def,    true;
        /// Log timestamp format
        log_timestamp_format:   String, true,   def,    "%Y-%m-%d %H:%M:%S.%3f".to_owned();
        /// Enable the log to output to Syslog
        use_syslog:             bool,   false,  def,    false;
        /// Log file path
        log_file:               String, false,  option;
        /// Log level |> Valid values are "trace", "debug", "info", "warn", "error" and "off"
        /// For a specific module append it as a comma separated value "info,path::to::module=debug"
        log_level:              String, false,  def,    "info".to_owned();

        /// Enable DB WAL |> Turning this off might lead to worse performance, but might help if using vaultwarden on some exotic filesystems,
        /// that do not support WAL. Please make sure you read project wiki on the topic before changing this setting.
        enable_db_wal:          bool,   false,  def,    true;

        /// Max database connection retries |> Number of times to retry the database connection during startup, with 1 second between each retry, set to 0 to retry indefinitely
        db_connection_retries:  u32,    false,  def,    15;

        /// Timeout in seconds when acquiring database connection
        database_timeout:       u32,    false,  def,    30;

        /// Timeout in seconds before idle connections to the database are closed
        database_idle_timeout:  u32,    false, def,     600;

        /// Database connection max pool size
        database_max_conns:     u32,    false,  def,    10;

        /// Database connection min pool size
        database_min_conns:     u32,    false,  def,    2;

        /// Database connection init |> SQL statements to run when creating a new database connection, mainly useful for connection-scoped pragmas. If empty, a database-specific default is used.
        database_conn_init:     String, false,  def,    String::new();

        /// Bypass admin page security (Know the risks!) |> Disables the Admin Token for the admin page so you may use your own auth in-front
        disable_admin_token:    bool,   false,  def,    false;

        /// Allowed iframe ancestors (Know the risks!) |> Allows other domains to embed the web vault into an iframe, useful for embedding into secure intranets. PassBundle: never the connector pages (security key, Duo, single sign-on), which only the vault itself and PassBundle's extension may frame
        allowed_iframe_ancestors: String, true, def,    String::new();

        /// HSTS for subdomains too |> PassBundle: adds includeSubDomains to the Strict-Transport-Security header, which the server sends when DOMAIN is https on a host name (never localhost or an address). Turn it on only when every name under DOMAIN's host serves HTTPS.
        hsts_include_subdomains:  bool,  true,  def,    false;

        /// PassBundle extension IDs |> PassBundle: the Chrome and Edge extension IDs, separated by commas, that may frame the vault's pages and ask for a security key's answer from them. Change it only for a development build of the extension loaded with another key.
        extension_ids:            String, false, def,   crate::keykeeper_origins::PASSBUNDLE_EXTENSION_IDS.to_owned();

        /// Allowed connect-src (Know the risks!) |> Allows other domains for URLs which can be loaded using script interfaces like the Forwarded email alias feature
        allowed_connect_src:      String, true, def,    String::new();

        // Keykeeper: an address's limit is generous, so an office behind one
        // address can log in together on rollout day, and each account has its
        // own strict one. See DESIGN.md, "Login limits".
        /// Seconds between login requests |> Number of seconds, on average, between login and 2FA requests from the same IP address before rate limiting kicks in. Each account also has its own limit, below
        login_ratelimit_seconds:       u16, false, def, 6;
        /// Max burst size for login requests |> Allow a burst of requests of up to this size, while maintaining the average indicated by `login_ratelimit_seconds`. Note that this applies to both the login and the 2FA, so it's recommended to allow a burst size of at least 2
        login_ratelimit_max_burst:     u16, false, def, 100;
        /// Seconds between login requests for one account |> Number of seconds, on average, between login and 2FA requests for the same email address from one network (an IPv4 /24 or IPv6 /64), before rate limiting kicks in. A device already signed in to the account isn't limited
        login_ratelimit_account_seconds:   u64, false, def, 60;
        /// Max burst size for login requests for one account |> Allow a burst of requests for one email address of up to this size, while maintaining the average indicated by `login_ratelimit_account_seconds`
        login_ratelimit_account_max_burst: u32, false, def, 10;
        /// Seconds between login requests for one account from anywhere |> Keykeeper: the account limit above counts per network; this one counts across every network, so guesses spread over many addresses stop too
        login_ratelimit_account_anywhere_seconds:   u64, false, def, 36;
        /// Max burst size for login requests for one account from anywhere |> Allow a burst of requests for one email address, from any address, of up to this size
        login_ratelimit_account_anywhere_max_burst: u32, false, def, 100;
        /// People who share the same site fix before it applies to everyone |> A fix made with the fill picker and shared fills for everyone on this server once this many different people with verified email addresses sent it (Keykeeper: DESIGN.md, "Site fixes")
        site_fix_reporters: u32, true, def, 3;
        /// Site fixes need approval |> PassBundle: a shared fix fills for everyone only once the server's operator also approves it on the admin page's Sites list. People who share fixes are counted only once they've verified their email address
        site_fixes_need_approval: bool, true, def, false;

        /// Seconds between unauthenticated requests |> Number of seconds, on average, between requests from the same IP address to any of the rate limited unauthenticated endpoints
        unauthenticated_ratelimit_seconds:   u16, false, def, 60;
        /// Max burst size for unauthenticated requests |> Allow a burst of requests of up to this size, while maintaining the average indicated by `unauthenticated_ratelimit_seconds`. This is shared between several endpoints, so it needs to be more lenient than the login one. Keykeeper: enough for an office of 50 to sign up together (pre-login counts against the login limit instead)
        unauthenticated_ratelimit_max_burst: u16, false, def, 150;

        /// Seconds between admin login requests |> Number of seconds, on average, between admin requests from the same IP address before rate limiting kicks in
        admin_ratelimit_seconds:       u16, false, def, 300;
        /// Max burst size for admin login requests |> Allow a burst of requests of up to this size, while maintaining the average indicated by `admin_ratelimit_seconds`
        admin_ratelimit_max_burst:     u16, false, def, 3;

        /// Admin session lifetime |> Set the lifetime of admin sessions to this value (in minutes).
        admin_session_lifetime:        u32, true,  def, 20;

        /// Enable groups (BETA!) (Know the risks!) |> Enables groups support for organizations (Currently contains known issues!).
        /// Keykeeper: on unless turned off. Organizations give shared folders to groups, and the tests cover them.
        org_groups_enabled:            bool, false, def, true;

        /// Increase note size limit (Know the risks!) |> Sets the secure note size limit to 100_000 instead of the default 10_000.
        /// WARNING: This could cause issues with clients. Also exports will not work on Bitwarden servers!
        increase_note_size_limit:      bool,  true,  def, false;
        /// Generated max_note_size value to prevent if..else matching during every check
        _max_note_size:                usize, false, generated, |c| if c.increase_note_size_limit {100_000} else {10_000};

        /// Enforce Single Org with Reset Password Policy |> Enforce that the Single Org policy is enabled before setting the Reset Password policy
        /// Bitwarden enforces this by default. In Vaultwarden we encouraged to use multiple organizations because groups were not available.
        /// Setting this to true will enforce the Single Org Policy to be enabled before you can enable the Reset Password policy.
        enforce_single_org_with_reset_pw_policy: bool, false, def, false;

        /// Prefer IPv6 (AAAA) resolving |> This settings configures the DNS resolver to resolve IPv6 first, and if not available try IPv4
        /// This could be useful in IPv6 only environments.
        dns_prefer_ipv6: bool, true, def, false;
    },

    /// OpenID Connect SSO settings
    sso {
        /// Enabled
        sso_enabled:                    bool,   true,   def,    false;
        /// Only SSO login |> Disable Email+Master Password login
        sso_only:                       bool,   true,   def,    false;
        /// Allow SSO flow to create account |> You probably want to disable it when using a public provider
        sso_signups_allowed:            bool,   true,   def,    true;
        /// Allow email association |> Associate existing non-SSO user based on email
        sso_signups_match_email:        bool,   true,   def,    true;
        /// Allow unknown email verification status |> Allowing this with `SSO_SIGNUPS_MATCH_EMAIL=true` open potential account takeover.
        sso_allow_unknown_email_verification: bool, true, def, false;
        /// Client ID
        sso_client_id:                  String, true,   def,    String::new();
        /// Client Key
        sso_client_secret:              Pass,   true,   def,    String::new();
        /// Authority Server |> Base url of the OIDC provider discovery endpoint (without `/.well-known/openid-configuration`)
        sso_authority:                  String, true,   def,    String::new();
        /// Authorization request scopes |> List the of the needed scope (`openid` is implicit)
        sso_scopes:                     String, true,  def,   "email profile".to_owned();
        /// Authorization request extra parameters
        sso_authorize_extra_params:     String, true,  def,    String::new();
        /// Use PKCE during Authorization flow
        sso_pkce:                       bool,   true,   def,    true;
        /// Regex for additional trusted Id token audience |> By default only the client_id is trusted.
        sso_audience_trusted:           String, true,  option;
        /// CallBack Path |> Generated from Domain.
        sso_callback_path:              String, true,  generated, |c| generate_sso_callback_path(&c.domain);
        /// Optional SSO master password policy |> Ex format: '{"enforceOnLogin":false,"minComplexity":3,"minLength":12,"requireLower":false,"requireNumbers":false,"requireSpecial":false,"requireUpper":false}'
        sso_master_password_policy:     String, true,  option;
        /// Use SSO only for auth not the session lifecycle |> Use default Vaultwarden session lifecycle (Idle refresh token valid for 30days)
        sso_auth_only_not_session:      bool,   true,   def,    false;
        /// Client cache for discovery endpoint. |> Duration in seconds (0 to disable). More details: https://github.com/dani-garcia/vaultwarden/wiki/Enabling-SSO-support-using-OpenId-Connect#client-cache
        sso_client_cache_expiration:    u32,    true,   def,    0;
        /// Log all tokens |> `LOG_LEVEL=debug` or `LOG_LEVEL=info,vaultwarden::sso=debug` is required
        sso_debug_tokens:               bool,   true,   def,    false;
        /// Microsoft sign-in address |> PassBundle: where organizations' "Sign in with Microsoft Entra ID" goes. Change it only to test against a stand-in on this machine.
        sso_entra_authority:            String, false,  def,    "https://login.microsoftonline.com".to_owned();
        /// DNS server for domain checks |> PassBundle: the address and port of the DNS server that checks organizations' domain TXT records. Empty uses the system's resolver.
        sso_domain_dns_server:          String, false,  option;
    },

    /// Yubikey settings
    yubico: _enable_yubico {
        /// Enabled
        _enable_yubico:         bool,   true,   def,     true;
        /// Client ID
        yubico_client_id:       String, true,   option;
        /// Secret Key
        yubico_secret_key:      Pass,   true,   option;
        /// Server
        yubico_server:          String, false,  option;
    },

    /// Global Duo settings (Note that users can override them)
    duo: _enable_duo {
        /// Enabled
        _enable_duo:            bool,   true,   def,     true;
        /// Client Id
        duo_ikey:               String, true,   option;
        /// Client Secret
        duo_skey:               Pass,   true,   option;
        /// Host
        duo_host:               String, false,  option;
    },

    /// SMTP Email Settings
    smtp: _enable_smtp {
        // Keykeeper: every email setting is set only in the environment, so
        // someone with the admin page can't send the server's email, with its
        // sign-in codes and links, somewhere else (DESIGN.md, "The admin page").
        /// Enabled
        _enable_smtp:                  bool,   false,   def,     true;
        /// Use Sendmail |> Whether to send mail via the `sendmail` command
        use_sendmail:                  bool,   false,   def,     false;
        /// Sendmail Command |> Which sendmail command to use. The one found in the $PATH is used if not specified.
        sendmail_command:              String, false,  option;
        /// Host
        smtp_host:                     String, false,   option;
        /// DEPRECATED smtp_ssl |> DEPRECATED - Please use SMTP_SECURITY
        smtp_ssl:                      bool,   false,  option;
        /// DEPRECATED smtp_explicit_tls |> DEPRECATED - Please use SMTP_SECURITY
        smtp_explicit_tls:             bool,   false,  option;
        /// Secure SMTP |> ("starttls", "force_tls", "off") Enable a secure connection. Default is "starttls" (Explicit - ports 587 or 25), "force_tls" (Implicit - port 465) or "off", no encryption
        smtp_security:                 String, false,   auto,    |c| smtp_convert_deprecated_ssl_options(c.smtp_ssl, c.smtp_explicit_tls); // TODO: After deprecation make it `def, "starttls".to_string()`
        /// Port
        smtp_port:                     u16,    false,   auto,    |c| if c.smtp_security == *"force_tls" {465} else if c.smtp_security == *"starttls" {587} else {25};
        /// From Address
        smtp_from:                     String, false,   def,     String::new();
        /// From Name
        smtp_from_name:                String, false,   def,     "PassBundle".to_owned();
        /// Username
        smtp_username:                 String, false,   option;
        /// Password
        smtp_password:                 Pass,   false,   option;
        /// SMTP Auth mechanism |> Defaults for SSL is "Plain" and "Login" and nothing for Non-SSL connections. Possible values: ["Plain", "Login", "Xoauth2"]. Multiple options need to be separated by a comma ','.
        smtp_auth_mechanism:           String, false,   option;
        /// SMTP connection timeout |> Number of seconds when to stop trying to connect to the SMTP server
        smtp_timeout:                  u16,    false,   def,     15;
        /// Server name sent during HELO |> By default this value should be the machine's hostname, but might need to be changed in case it trips some anti-spam filters
        helo_name:                     String, false,   option;
        /// Embed images as email attachments.
        smtp_embed_images:             bool,   false,   def,     true;
        /// _smtp_img_src
        _smtp_img_src:                 String, false, generated, |c| generate_smtp_img_src(c.smtp_embed_images, &c.domain);
        /// Enable SMTP debugging (Know the risks!) |> DANGEROUS: Enabling this will output very detailed SMTP messages. This could contain sensitive information like passwords and usernames! Only enable this during troubleshooting!
        smtp_debug:                    bool,   false,  def,     false;
        /// Accept Invalid Certs (Know the risks!) |> DANGEROUS: Allow invalid certificates. This option introduces significant vulnerabilities to man-in-the-middle attacks!
        smtp_accept_invalid_certs:     bool,   false,   def,     false;
        /// Accept Invalid Hostnames (Know the risks!) |> DANGEROUS: Allow invalid hostnames. This option introduces significant vulnerabilities to man-in-the-middle attacks!
        smtp_accept_invalid_hostnames: bool,   false,   def,     false;
    },

    /// Email 2FA Settings
    email_2fa: _enable_email_2fa {
        /// Enabled |> Disabling will prevent users from setting up new email 2FA and using existing email 2FA configured
        _enable_email_2fa:      bool,   true,   auto,    |c| c._enable_smtp && (c.smtp_host.is_some() || c.use_sendmail);
        /// Email token size |> Number of digits in an email 2FA token (min: 6, max: 255). Note that the Bitwarden clients are hardcoded to mention 6 digit codes regardless of this setting.
        email_token_size:       u8,     true,   def,      6;
        /// Token expiration time |> Maximum time in seconds a token is valid. The time the user has to open email client and copy token.
        email_expiration_time:  u32,    true,   def,      600;
        /// Maximum attempts |> Maximum attempts before an email token is reset and a new email will need to be sent
        email_attempts_limit:   u8,     true,   def,      3;
        /// Setup email 2FA at signup |> Setup email 2FA provider on registration regardless of any organization policy
        email_2fa_enforce_on_verified_invite: bool,   true,   def,      false;
        /// Auto-enable 2FA (Know the risks!) |> Automatically setup email 2FA as fallback provider when needed
        email_2fa_auto_fallback: bool,  true,   def,      false;
    },
}

/// Keykeeper: Microsoft's clouds, for Sentinel: sign-in hosts, and the
/// monitoring domains that scopes and ingestion endpoints are under.
const AZURE_LOGIN_HOSTS: [&str; 4] = [
    "login.microsoftonline.com",
    "login.microsoftonline.us",
    "login.chinacloudapi.cn",
    "login.partner.microsoftonline.cn",
];
const AZURE_MONITOR_DOMAINS: [&str; 3] = ["monitor.azure.com", "monitor.azure.us", "monitor.azure.cn"];

fn check_azure(cfg: &ConfigItems) -> Result<(), String> {
    let test = cfg.event_streaming_azure_test;
    if cfg.event_streaming_azure_ca_file.is_some() && !test {
        return Err(
            "`EVENT_STREAMING_AZURE_CA_FILE` is only for tests: set `EVENT_STREAMING_AZURE_TEST` too, or unset it"
                .into(),
        );
    }
    let https_host = |name: &str, value: &str| -> Result<String, String> {
        match Url::parse(value) {
            Ok(u) if u.scheme() == "https" && u.host_str().is_some() => Ok(u.host_str().unwrap_or_default().to_owned()),
            _ => Err(format!("`{name}` must be an https URL")),
        }
    };
    let login = https_host("EVENT_STREAMING_AZURE_LOGIN_URL", &cfg.event_streaming_azure_login_url)?;
    let scope = https_host("EVENT_STREAMING_AZURE_SCOPE", &cfg.event_streaming_azure_scope)?;
    let suffix = cfg.event_streaming_azure_ingest_suffix.trim_start_matches('.');
    if suffix.is_empty() || !suffix.contains('.') {
        return Err("`EVENT_STREAMING_AZURE_INGEST_SUFFIX` must be a domain, like .ingest.monitor.azure.com".into());
    }
    if test {
        return Ok(());
    }
    if !AZURE_LOGIN_HOSTS.contains(&login.as_str()) {
        return Err(format!(
            "`EVENT_STREAMING_AZURE_LOGIN_URL` must be Microsoft Entra's sign-in, one of: {}",
            AZURE_LOGIN_HOSTS.map(|h| format!("https://{h}")).join(", ")
        ));
    }
    if !AZURE_MONITOR_DOMAINS.contains(&scope.as_str()) {
        return Err(format!(
            "`EVENT_STREAMING_AZURE_SCOPE` must be Azure Monitor's, like https://monitor.azure.com//.default (on {})",
            AZURE_MONITOR_DOMAINS.join(", ")
        ));
    }
    if !AZURE_MONITOR_DOMAINS.iter().any(|d| suffix.ends_with(&format!(".{d}"))) {
        return Err(format!(
            "`EVENT_STREAMING_AZURE_INGEST_SUFFIX` must be under Azure Monitor's domain ({})",
            AZURE_MONITOR_DOMAINS.join(", ")
        ));
    }
    Ok(())
}

fn validate_config(cfg: &ConfigItems, on_update: bool) -> Result<(), Error> {
    // Keykeeper: event streaming's private networks.
    if let Err(e) = crate::keykeeper_streaming::guard::Policy::parse(&cfg.event_streaming_allowed_networks) {
        err!(format!("`EVENT_STREAMING_ALLOWED_NETWORKS` is invalid: {e}"))
    }
    // Keykeeper: push to phones' hosts, and its settings for tests, which
    // never go with a public DOMAIN (DESIGN.md, "Push to phones").
    if let Err(e) = crate::keykeeper_push::guard::parse_hosts(&cfg.unified_push_allowed_hosts) {
        err!(format!("`UNIFIED_PUSH_ALLOWED_HOSTS` is invalid: {e}"))
    }
    if cfg.unified_push_test_only_ca_file.is_some() && !cfg.unified_push_test_only_allow_private_addresses {
        err!(
            "`UNIFIED_PUSH_TEST_ONLY_CA_FILE` is only for tests: set `UNIFIED_PUSH_TEST_ONLY_ALLOW_PRIVATE_ADDRESSES` too, or unset it"
        )
    }
    if (cfg.unified_push_test_only_allow_private_addresses || cfg.unified_push_test_only_ca_file.is_some())
        && domain_is_public(&cfg.domain)
    {
        err!(
            "`UNIFIED_PUSH_TEST_ONLY_ALLOW_PRIVATE_ADDRESSES` and `UNIFIED_PUSH_TEST_ONLY_CA_FILE` are for test servers only, never on a public `DOMAIN`"
        )
    }
    // Keykeeper: Sentinel's sign-in, scope, and ingestion domain are
    // Microsoft's (a public or national cloud), over https, unless a test
    // stand-in is allowed; only a stand-in has its own certificate authority.
    if let Err(e) = check_azure(cfg) {
        err!(e)
    }

    // Validate connection URL is valid and DB feature is enabled
    #[cfg(sqlite)]
    {
        use crate::db::DbConnType;
        let url = &cfg.database_url;
        if DbConnType::from_url(url)? == DbConnType::Sqlite {
            let file_path = url.strip_prefix("sqlite://").unwrap_or(url);
            if file_path.contains('/') {
                let path = std::path::Path::new(file_path);
                if let Some(parent) = path.parent()
                    && !parent.is_dir()
                {
                    err!(format!(
                        "SQLite database directory `{}` does not exist or is not a directory",
                        parent.display()
                    ));
                }
            }
        }
    }

    // Keykeeper: a public server doesn't start until its client IP header is
    // chosen (DESIGN.md, "The client's address").
    if let Some(problem) = ip_header_problem(cfg) {
        err!(problem)
    }
    let trusted_proxies = cfg.ip_header_trusted_proxies.trim();
    if cfg._domain_public && cfg._ip_header_enabled && trusted_proxies.eq_ignore_ascii_case("all") {
        println!(
            "[WARNING] IP_HEADER_TRUSTED_PROXIES is `all`: anyone who reaches this server can set {} and choose the \
             address that login limits, allowed networks, and logs see. List your proxy's address instead.\n",
            cfg.ip_header
        );
    }
    if !trusted_proxies.eq_ignore_ascii_case("all") && !trusted_proxies.eq_ignore_ascii_case("local") {
        for entry in trusted_proxies.split(',').filter(|e| !e.trim().is_empty()) {
            if crate::auth::parse_trusted_proxy(entry).is_none() {
                err!(format!(
                    "Invalid IP_HEADER_TRUSTED_PROXIES entry `{}`, expected an IP or CIDR range",
                    entry.trim()
                ));
            }
        }
    }

    if cfg.password_iterations < 100_000 {
        err!("PASSWORD_ITERATIONS should be at least 100000 or higher. The default is 600000!");
    }

    let limit = 256;
    if cfg.database_max_conns < 1 || cfg.database_max_conns > limit {
        err!(format!("`DATABASE_MAX_CONNS` contains an invalid value. Ensure it is between 1 and {limit}.",));
    }

    if cfg.database_min_conns < 1 || cfg.database_min_conns > limit {
        err!(format!("`DATABASE_MIN_CONNS` contains an invalid value. Ensure it is between 1 and {limit}.",));
    }

    if cfg.database_min_conns > cfg.database_max_conns {
        err!("`DATABASE_MIN_CONNS` must be less than or equal to `DATABASE_MAX_CONNS`.");
    }

    if cfg.database_timeout < 1 {
        err!("`DATABASE_TIMEOUT` must be at least 1 second");
    }

    if cfg.database_idle_timeout < 1 {
        err!("`DATABASE_IDLE_TIMEOUT` must be at least 1 second");
    }

    if let Some(log_file) = &cfg.log_file
        && std::fs::OpenOptions::new().append(true).create(true).open(log_file).is_err()
    {
        err!("Unable to write to log file", log_file);
    }

    let dom = cfg.domain.to_lowercase();
    if !dom.starts_with("http://") && !dom.starts_with("https://") {
        err!(
            "DOMAIN variable needs to contain the protocol (http, https). Use 'http[s]://bw.example.com' instead of 'bw.example.com'"
        );
    }

    // Keykeeper: the extensions that may frame the vault's pages.
    if let Err(e) = crate::keykeeper_origins::validate_extension_ids(&cfg.extension_ids) {
        err!(e);
    }

    // Keykeeper: empty (the default) keeps Fill Assist off; a feed someone sets
    // gets upstream's checks.
    if !fill_assist_rules_url_is_valid(&cfg.fill_assist_rules_url) {
        err!(
            "`FILL_ASSIST_RULES_URL` must be empty, or a valid HTTPS URL without credentials, query parameters, fragments, or surrounding whitespace."
        );
    }
    if cfg.fill_assist_rules_url.is_empty()
        && parse_experimental_client_feature_flags(
            &cfg.experimental_client_feature_flags,
            &FeatureFlagFilter::ValidOnly,
        )
        .contains_key(FILL_ASSIST_FLAG)
    {
        println!(
            "[WARNING] `EXPERIMENTAL_CLIENT_FEATURE_FLAGS` lists {FILL_ASSIST_FLAG}, but `FILL_ASSIST_RULES_URL` is empty, \
             so Fill Assist stays off. Set `FILL_ASSIST_RULES_URL` to a rules feed to turn it on.\n"
        );
    }

    // Keykeeper: whose site rules feed the server mirrors (api/core/keykeeper_site_rules.rs).
    if let Err(e) =
        crate::api::core::keykeeper_site_rules::parse_setting(&cfg.site_rules_feed, &cfg.site_rules_feed_key)
    {
        err!(e);
    }

    let connect_src = cfg.allowed_connect_src.to_lowercase();
    for url in connect_src.split_whitespace() {
        if !url.starts_with("https://") || Url::parse(url).is_err() {
            err!(
                "ALLOWED_CONNECT_SRC variable contains one or more invalid URLs. Only FQDN's starting with https are allowed"
            );
        }
    }

    let whitelist = &cfg.signups_domains_whitelist;
    if !whitelist.is_empty() && whitelist.split(',').any(|d| d.trim().is_empty()) {
        err!("`SIGNUPS_DOMAINS_WHITELIST` contains empty tokens");
    }

    let org_creation_users = cfg.org_creation_users.trim().to_lowercase();
    if !(org_creation_users.is_empty() || org_creation_users == "all" || org_creation_users == "none")
        && org_creation_users.split(',').any(|u| !u.contains('@'))
    {
        err!("`ORG_CREATION_USERS` contains invalid email addresses");
    }

    if let Some(ref token) = cfg.admin_token
        && token.trim().is_empty()
        && !cfg.disable_admin_token
    {
        println!("[WARNING] `ADMIN_TOKEN` is enabled but has an empty value, so the admin page will be disabled.");
        println!("[WARNING] To enable the admin page without a token, use `DISABLE_ADMIN_TOKEN`.");
    }

    if cfg.push_enabled && (cfg.push_installation_id == String::new() || cfg.push_installation_key == String::new()) {
        err!(
            "Misconfigured Push Notification service\n\
            ########################################################################################\n\
            # It looks like you enabled Push Notification feature, but didn't configure it         #\n\
            # properly. Make sure the installation id and key from https://bitwarden.com/host are  #\n\
            # added to your configuration.                                                         #\n\
            ########################################################################################\n"
        )
    }

    if cfg.push_enabled {
        let push_relay_uri = cfg.push_relay_uri.to_lowercase();
        if !push_relay_uri.starts_with("https://") {
            err!("`PUSH_RELAY_URI` must start with 'https://'.")
        }

        if Url::parse(&push_relay_uri).is_err() {
            err!("Invalid URL format for `PUSH_RELAY_URI`.");
        }

        let push_identity_uri = cfg.push_identity_uri.to_lowercase();
        if !push_identity_uri.starts_with("https://") {
            err!("`PUSH_IDENTITY_URI` must start with 'https://'.")
        }

        if Url::parse(&push_identity_uri).is_err() {
            err!("Invalid URL format for `PUSH_IDENTITY_URI`.");
        }
    }

    let invalid_flags = parse_experimental_client_feature_flags(
        &cfg.experimental_client_feature_flags,
        &FeatureFlagFilter::InvalidOnly,
    );
    if !invalid_flags.is_empty() {
        let feature_flags_error = format!(
            "Unrecognized experimental client feature flags: {invalid_flags:?}.\n\
                     Please ensure all feature flags are spelled correctly and that they are supported in this version.\n\
                     Supported flags: {SUPPORTED_FEATURE_FLAGS:?}\n"
        );
        if on_update {
            err!(feature_flags_error);
        }
        println!("[WARNING] {feature_flags_error}");
    }

    #[expect(clippy::items_after_statements, reason = "Keep this close to where it is used")]
    const MAX_FILESIZE_KB: i64 = i64::MAX >> 10;

    if let Some(limit) = cfg.user_attachment_limit
        && !(0i64..=MAX_FILESIZE_KB).contains(&limit)
    {
        err!("`USER_ATTACHMENT_LIMIT` is out of bounds");
    }

    if let Some(limit) = cfg.org_attachment_limit
        && !(0i64..=MAX_FILESIZE_KB).contains(&limit)
    {
        err!("`ORG_ATTACHMENT_LIMIT` is out of bounds");
    }

    if let Some(limit) = cfg.user_send_limit
        && !(0i64..=MAX_FILESIZE_KB).contains(&limit)
    {
        err!("`USER_SEND_LIMIT` is out of bounds");
    }

    if cfg._enable_duo
        && (cfg.duo_host.is_some() || cfg.duo_ikey.is_some() || cfg.duo_skey.is_some())
        && !(cfg.duo_host.is_some() && cfg.duo_ikey.is_some() && cfg.duo_skey.is_some())
    {
        err!("All Duo options need to be set for global Duo support")
    }

    // Keykeeper: single sign-on is set up per organization, in its admin
    // console (api/core/keykeeper_sso). Upstream's one server-wide provider,
    // which links accounts by email, stays in the code for merges but is
    // refused here. See DESIGN.md, "Sign in with Microsoft Entra ID".
    if cfg.sso_enabled {
        err!(
            "SSO_ENABLED isn't used by PassBundle: each organization sets up its own single sign-on on its Settings page. Unset SSO_ENABLED."
        )
    }
    validate_entra_authority(&cfg.sso_entra_authority)?;
    if let Some(server) = &cfg.sso_domain_dns_server
        && server.parse::<std::net::SocketAddr>().is_err()
    {
        err!(format!("`SSO_DOMAIN_DNS_SERVER` must be an address and port, such as 127.0.0.1:53, not {server}"))
    }

    if cfg.sso_enabled {
        if cfg.sso_client_id.is_empty() || cfg.sso_client_secret.is_empty() || cfg.sso_authority.is_empty() {
            err!("`SSO_CLIENT_ID`, `SSO_CLIENT_SECRET` and `SSO_AUTHORITY` must be set for SSO support")
        }

        validate_internal_sso_issuer_url(&cfg.sso_authority)?;
        validate_internal_sso_redirect_url(&cfg.sso_callback_path)?;
        validate_sso_master_password_policy(cfg.sso_master_password_policy.as_ref())?;
    }

    if cfg._enable_yubico {
        if cfg.yubico_client_id.is_some() != cfg.yubico_secret_key.is_some() {
            err!("Both `YUBICO_CLIENT_ID` and `YUBICO_SECRET_KEY` must be set for Yubikey OTP support")
        }

        if let Some(yubico_server) = &cfg.yubico_server {
            let yubico_server = yubico_server.to_lowercase();
            if !yubico_server.starts_with("https://") {
                err!(
                    "`YUBICO_SERVER` must be a valid URL and start with 'https://'. Either unset this variable or provide a valid URL."
                )
            }
        }
    }

    if cfg._enable_smtp {
        match cfg.smtp_security.as_str() {
            "off" | "starttls" | "force_tls" => (),
            _ => err!(
                "`SMTP_SECURITY` is invalid. It needs to be one of the following options: starttls, force_tls or off"
            ),
        }

        if cfg.use_sendmail {
            let command = cfg.sendmail_command.clone().unwrap_or_else(|| format!("sendmail{EXE_SUFFIX}"));

            let mut path = std::path::PathBuf::from(&command);
            // Check if we can find the sendmail command to execute when no absolute path is given
            if !path.is_absolute() {
                let Ok(which_path) = which::which(&command) else {
                    err!(format!("sendmail command {command} not found in $PATH"))
                };
                path = which_path;
            }

            match path.metadata() {
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    err!(format!("sendmail command not found at `{path:?}`"))
                }
                Err(err) => {
                    err!(format!("failed to access sendmail command at `{path:?}`: {err}"))
                }
                Ok(metadata) => {
                    if metadata.is_dir() {
                        err!(format!("sendmail command at `{path:?}` isn't a directory"));
                    }

                    #[cfg(unix)]
                    if nix::unistd::access(&path, nix::unistd::AccessFlags::X_OK).is_err() {
                        err!(format!("sendmail command at `{path:?}` isn't executable"));
                    }
                }
            }
        } else {
            if cfg.smtp_host.is_some() == cfg.smtp_from.is_empty() {
                err!("Both `SMTP_HOST` and `SMTP_FROM` need to be set for email support without `USE_SENDMAIL`")
            }

            if cfg.smtp_username.is_some() != cfg.smtp_password.is_some() {
                err!(
                    "Both `SMTP_USERNAME` and `SMTP_PASSWORD` need to be set to enable email authentication without `USE_SENDMAIL`"
                )
            }
        }

        if (cfg.smtp_host.is_some() || cfg.use_sendmail) && !is_valid_email(&cfg.smtp_from) {
            err!(format!("SMTP_FROM '{}' is not a valid email address", cfg.smtp_from))
        }

        if cfg._enable_email_2fa && cfg.email_token_size < 6 {
            err!("`EMAIL_TOKEN_SIZE` has a minimum size of 6")
        }
    }

    if cfg._enable_email_2fa && !(cfg.smtp_host.is_some() || cfg.use_sendmail) {
        err!("To enable email 2FA, a mail transport must be configured")
    }

    if !cfg._enable_email_2fa && cfg.email_2fa_enforce_on_verified_invite {
        err!("To enforce email 2FA on verified invitations, email 2fa has to be enabled!");
    }
    if !cfg._enable_email_2fa && cfg.email_2fa_auto_fallback {
        err!("To use email 2FA as automatic fallback, email 2fa has to be enabled!");
    }

    // Check if the HTTP request block regex is valid
    if let Some(ref r) = cfg.http_request_block_regex {
        let validate_regex = regex::Regex::new(r);
        match validate_regex {
            Ok(_) => (),
            Err(e) => err!(format!("`HTTP_REQUEST_BLOCK_REGEX` is invalid: {e:#?}")),
        }
    }

    // Check if the icon service is valid
    let icon_service = cfg.icon_service.as_str();
    match icon_service {
        "internal" | "bitwarden" | "duckduckgo" | "google" => (),
        _ => {
            if !icon_service.starts_with("http") {
                err!(format!("Icon service URL `{icon_service}` must start with \"http\""))
            }
            match icon_service.matches("{}").count() {
                1 => (), // nominal
                0 => err!(format!("Icon service URL `{icon_service}` has no placeholder \"{{}}\"")),
                _ => err!(format!("Icon service URL `{icon_service}` has more than one placeholder \"{{}}\"")),
            }
        }
    }

    // Check if the icon redirect code is valid
    match cfg.icon_redirect_code {
        301 | 302 | 307 | 308 => (),
        _ => err!("Only HTTP 301/302 and 307/308 redirects are supported"),
    }

    if cfg.invitation_expiration_hours < 1 {
        err!("`INVITATION_EXPIRATION_HOURS` has a minimum duration of 1 hour")
    }

    if !(1..=90).contains(&cfg.two_factor_remember_days) {
        err!("`TWO_FACTOR_REMEMBER_DAYS` must be between 1 and 90 days")
    }

    // Validate schedule crontab format
    if !cfg.send_purge_schedule.is_empty() && cfg.send_purge_schedule.parse::<Schedule>().is_err() {
        err!("`SEND_PURGE_SCHEDULE` is not a valid cron expression")
    }

    if !cfg.trash_purge_schedule.is_empty() && cfg.trash_purge_schedule.parse::<Schedule>().is_err() {
        err!("`TRASH_PURGE_SCHEDULE` is not a valid cron expression")
    }

    if !cfg.incomplete_2fa_schedule.is_empty() && cfg.incomplete_2fa_schedule.parse::<Schedule>().is_err() {
        err!("`INCOMPLETE_2FA_SCHEDULE` is not a valid cron expression")
    }

    if !cfg.emergency_notification_reminder_schedule.is_empty()
        && cfg.emergency_notification_reminder_schedule.parse::<Schedule>().is_err()
    {
        err!("`EMERGENCY_NOTIFICATION_REMINDER_SCHEDULE` is not a valid cron expression")
    }

    if !cfg.emergency_request_timeout_schedule.is_empty()
        && cfg.emergency_request_timeout_schedule.parse::<Schedule>().is_err()
    {
        err!("`EMERGENCY_REQUEST_TIMEOUT_SCHEDULE` is not a valid cron expression")
    }

    if !cfg.event_cleanup_schedule.is_empty() && cfg.event_cleanup_schedule.parse::<Schedule>().is_err() {
        err!("`EVENT_CLEANUP_SCHEDULE` is not a valid cron expression")
    }

    if !cfg.auth_request_purge_schedule.is_empty() && cfg.auth_request_purge_schedule.parse::<Schedule>().is_err() {
        err!("`AUTH_REQUEST_PURGE_SCHEDULE` is not a valid cron expression")
    }

    if !cfg.duo_context_purge_schedule.is_empty() && cfg.duo_context_purge_schedule.parse::<Schedule>().is_err() {
        err!("`DUO_CONTEXT_PURGE_SCHEDULE` is not a valid cron expression")
    }

    if !cfg.purge_incomplete_sso_auth.is_empty() && cfg.purge_incomplete_sso_auth.parse::<Schedule>().is_err() {
        err!("`PURGE_INCOMPLETE_SSO_AUTH` is not a valid cron expression")
    }

    if cfg.login_ratelimit_seconds < 1 {
        err!("`LOGIN_RATELIMIT_SECONDS` must be at least 1 second");
    }

    if cfg.login_ratelimit_max_burst < 1 {
        err!("`LOGIN_RATELIMIT_MAX_BURST` must be at least 1");
    }

    if cfg.admin_ratelimit_seconds < 1 {
        err!("`ADMIN_RATELIMIT_SECONDS` must be at least 1 second");
    }

    if cfg.admin_ratelimit_max_burst < 1 {
        err!("`ADMIN_RATELIMIT_MAX_BURST` must be at least 1");
    }

    if cfg.unauthenticated_ratelimit_seconds < 1 {
        err!("`UNAUTHENTICATED_RATELIMIT_SECONDS` must be at least 1 second");
    }

    if cfg.unauthenticated_ratelimit_max_burst < 1 {
        err!("`UNAUTHENTICATED_RATELIMIT_MAX_BURST` must be at least 1");
    }

    // Keykeeper: the daily look for attachments whose file never came.
    if !cfg.unfinished_uploads_schedule.is_empty() && cfg.unfinished_uploads_schedule.parse::<Schedule>().is_err() {
        err!("`UNFINISHED_UPLOADS_SCHEDULE` is not a valid cron expression")
    }
    // Keykeeper: the daily reading of MSP clients' seats.
    if !cfg.msp_seats_schedule.is_empty() && cfg.msp_seats_schedule.parse::<Schedule>().is_err() {
        err!("`MSP_SEATS_SCHEDULE` is not a valid cron expression")
    }
    // Keykeeper: the job that moves requests to get back into an account.
    if !cfg.recovery_schedule.is_empty() && cfg.recovery_schedule.parse::<Schedule>().is_err() {
        err!("`RECOVERY_SCHEDULE` is not a valid cron expression")
    }
    // Keykeeper: looking again at what the payment provider says. The provider's
    // own settings are checked where they're read (`keykeeper_billing::init`).
    if !cfg.billing_look_schedule.is_empty() && cfg.billing_look_schedule.parse::<Schedule>().is_err() {
        err!("`BILLING_LOOK_SCHEDULE` is not a valid cron expression")
    }
    if !cfg.billing_invoice_schedule.is_empty() && cfg.billing_invoice_schedule.parse::<Schedule>().is_err() {
        err!("`BILLING_INVOICE_SCHEDULE` is not a valid cron expression")
    }

    // Keykeeper: what plans give (DESIGN.md, "Plans and billing").
    let contact = cfg.billing_contact.trim();
    if !contact.is_empty()
        && (contact.chars().any(char::is_whitespace)
            || contact.split('@').count() != 2
            || contact.starts_with('@')
            || contact.ends_with('@'))
    {
        err!("`BILLING_CONTACT` is an email address, such as hello@example.com")
    }
    if !(0..=366).contains(&cfg.plan_grace_days) {
        err!("`PLAN_GRACE_DAYS` must be between 0 and 366")
    }
    if !(0..=366).contains(&cfg.plan_owners_only_days) {
        err!("`PLAN_OWNERS_ONLY_DAYS` must be between 0 and 366")
    }
    if !(1..=366).contains(&cfg.plan_trial_days) {
        err!("`PLAN_TRIAL_DAYS` must be between 1 and 366")
    }
    if !(1..=366).contains(&cfg.plan_left_msp_days) {
        err!("`PLAN_LEFT_MSP_DAYS` must be between 1 and 366")
    }
    if !cfg.plan_reminders_schedule.is_empty() && cfg.plan_reminders_schedule.parse::<Schedule>().is_err() {
        err!("`PLAN_REMINDERS_SCHEDULE` is not a valid cron expression")
    }
    if cfg.plan_families_people < 1 {
        err!("`PLAN_FAMILIES_PEOPLE` must be at least 1")
    }
    if cfg.plan_premium_storage_gb < 0 || cfg.plan_org_storage_gb_per_person < 0 || cfg.plan_org_storage_min_gb < 0 {
        err!(
            "`PLAN_PREMIUM_STORAGE_GB`, `PLAN_ORG_STORAGE_GB_PER_PERSON`, and `PLAN_ORG_STORAGE_MIN_GB` can't be negative"
        )
    }
    // Keykeeper: an MSP's own company (DESIGN.md, "An MSP's own company").
    if !(0..=1_000_000).contains(&cfg.msp_own_company_seats) {
        err!("`MSP_OWN_COMPANY_SEATS` must be between 0 and 1000000")
    }
    if !(1..=1_000_000).contains(&cfg.msp_own_company_ratio) {
        err!("`MSP_OWN_COMPANY_RATIO` must be between 1 and 1000000")
    }

    if !cfg.disable_admin_token {
        match cfg.admin_token.as_ref() {
            Some(t) if t.starts_with("$argon2") => {
                if let Err(e) = argon2::password_hash::phc::PasswordHash::new(t) {
                    err!(format!("The configured Argon2 PHC in `ADMIN_TOKEN` is invalid: '{e}'"))
                }
            }
            Some(_) => {
                println!(
                    "[NOTICE] You are using a plain text `ADMIN_TOKEN` which is insecure.\n\
                Please generate a secure Argon2 PHC string by using `vaultwarden hash` or `argon2`.\n\
                See: https://github.com/dani-garcia/vaultwarden/wiki/Enabling-admin-page#secure-the-admin_token\n"
                );
            }
            _ => {}
        }
    }

    if cfg.increase_note_size_limit {
        println!("[WARNING] Secure Note size limit is increased to 100_000!");
        println!("[WARNING] This could cause issues with clients. Also exports will not work on Bitwarden servers!.");
    }
    Ok(())
}

/// Keykeeper: Microsoft's sign-in address over HTTPS, or a stand-in on this
/// machine for tests.
fn validate_entra_authority(authority: &str) -> Result<(), Error> {
    let Ok(url) = Url::parse(authority) else {
        err!(format!("`SSO_ENTRA_AUTHORITY` isn't a URL: {authority}"))
    };
    let local = matches!(url.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"));
    if url.scheme() != "https" && !(url.scheme() == "http" && local) {
        err!("`SSO_ENTRA_AUTHORITY` must use HTTPS (plain HTTP only for a stand-in on this machine)")
    }
    if url.query().is_some() || url.fragment().is_some() || !url.path().trim_end_matches('/').is_empty() {
        err!("`SSO_ENTRA_AUTHORITY` is a scheme and host only, such as https://login.microsoftonline.com")
    }
    Ok(())
}

fn validate_internal_sso_issuer_url(sso_authority: &String) -> Result<openidconnect::IssuerUrl, Error> {
    match openidconnect::IssuerUrl::new(sso_authority.clone()) {
        Err(err) => err!(format!("Invalid sso_authority URL ({sso_authority}): {err}")),
        Ok(issuer_url) => Ok(issuer_url),
    }
}

fn validate_internal_sso_redirect_url(sso_callback_path: &String) -> Result<openidconnect::RedirectUrl, Error> {
    match openidconnect::RedirectUrl::new(sso_callback_path.clone()) {
        Err(err) => err!(format!("Invalid sso_callback_path ({sso_callback_path} built using `domain`) URL: {err}")),
        Ok(redirect_url) => Ok(redirect_url),
    }
}

fn validate_sso_master_password_policy(
    sso_master_password_policy: Option<&String>,
) -> Result<Option<serde_json::Value>, Error> {
    let policy = sso_master_password_policy.as_ref().map(|mpp| serde_json::from_str::<serde_json::Value>(mpp));

    match policy {
        None => Ok(None),
        Some(Ok(jsobject @ serde_json::Value::Object(_))) => Ok(Some(jsobject)),
        Some(Ok(_)) => err!("Invalid sso_master_password_policy: parsed value is not a JSON object"),
        Some(Err(error)) => {
            err!(format!("Invalid sso_master_password_policy ({error}), Ensure that it's correctly escaped with ''"))
        }
    }
}

/// Extracts an RFC 6454 web origin from a URL.
fn extract_url_origin(url: &str) -> String {
    match Url::parse(url) {
        Ok(u) => u.origin().ascii_serialization(),
        Err(e) => {
            println!("Error validating domain: {e}");
            String::new()
        }
    }
}

/// Extracts the path from a URL.
/// All trailing '/' chars are trimmed, even if the path is a lone '/'.
/// Keykeeper: whether DOMAIN names a host on the public internet: a global IP
/// address, or a host name that isn't localhost, a single label, or a name
/// reserved for local networks or testing (.local, .test, .internal,
/// .home.arpa, and the like).
fn domain_is_public(domain: &str) -> bool {
    const LOCAL: [&str; 12] = [
        "localhost",
        "local",
        "localdomain",
        "test",
        "example",
        "invalid",
        "internal",
        "lan",
        "home",
        "corp",
        "intranet",
        "private",
    ];
    let Ok(url) = Url::parse(domain) else {
        return false;
    };
    match url.host() {
        Some(url::Host::Domain(name)) => {
            let name = name.trim_end_matches('.').to_ascii_lowercase();
            match name.rsplit_once('.') {
                Some((_, last)) => !LOCAL.contains(&last) && !name.ends_with(".home.arpa"),
                None => false,
            }
        }
        Some(url::Host::Ipv4(ip)) => crate::util::is_global(ip.into()),
        Some(url::Host::Ipv6(ip)) => crate::util::is_global(ip.into()),
        None => false,
    }
}

/// Keykeeper: the attachment and Send storage a person or organization gets
/// on a public https server unless its operator chose otherwise, in KB.
const HOSTED_STORAGE_KB: i64 = 1024 * 1024;

/// Keykeeper: safer defaults for what the operator of a server on a public
/// https address left unset (DESIGN.md, "Defaults on a public server"):
/// signups verify their email address, and each person and each organization
/// gets 1 GB for attachments, and each person 1 GB for Send files. A storage
/// limit of -1 means none, on any server.
///
/// Where plans are enforced, attachments go by the plan of whoever owns the
/// item ("Plans and billing"), so their 1 GB default gives way to it: the
/// attachment limits are then only what the operator chose, which a plan
/// never gives more than. What a person may keep in Send files stays the
/// server's, whatever their plan.
fn hosted_defaults(config: &mut ConfigItems, set: &ConfigBuilder) {
    let public = config._domain_public_https;
    if public && set.signups_verify.is_none() {
        config.signups_verify = true;
    }
    let by_plan = config.plans_enforced;
    for (limit, chosen, has_default) in [
        (&mut config.user_attachment_limit, set.user_attachment_limit, !by_plan),
        (&mut config.org_attachment_limit, set.org_attachment_limit, !by_plan),
        (&mut config.user_send_limit, set.user_send_limit, true),
    ] {
        if public && has_default && chosen.is_none() {
            *limit = Some(HOSTED_STORAGE_KB);
        }
        if limit.is_some_and(|l| l < 0) {
            *limit = None;
        }
    }
}

/// Keykeeper: why the server mustn't start with the client IP header it has,
/// if it mustn't. On a public DOMAIN the header has to be chosen: the default,
/// X-Real-IP, passes through Cloudflare and some proxies as the client sent
/// it, so anyone could choose the address that login limits, script tokens'
/// allowed networks, and logs see.
fn ip_header_problem(cfg: &ConfigItems) -> Option<String> {
    (cfg._domain_public && cfg._ip_header_enabled && !cfg._ip_header_set).then(|| {
        format!(
            "DOMAIN ({}) is a public address, so set IP_HEADER to the header your proxy puts the visitor's address in: \
             CF-Connecting-IP behind Cloudflare (a Cloudflare tunnel included), X-Real-IP behind a reverse proxy that \
             overwrites it with the address it got the request from, or none when nothing is in front of the server. \
             Set IP_HEADER_TRUSTED_PROXIES to the proxy's address too.",
            cfg.domain
        )
    })
}

/// Keykeeper: the client feature flag that turns on upstream's Fill Assist.
pub const FILL_ASSIST_FLAG: &str = "fill-assist-targeting-rules";

/// Keykeeper: whether `FILL_ASSIST_RULES_URL` is one the server takes: empty,
/// which keeps Fill Assist off (the default, so no server reaches Bitwarden's
/// feed by accident), or a feed by upstream's rule: an https URL with a host
/// and without credentials, a query, a fragment, or surrounding whitespace.
fn fill_assist_rules_url_is_valid(url: &str) -> bool {
    url.is_empty()
        || Url::parse(url).is_ok_and(|parsed| {
            parsed.scheme() == "https"
                && parsed.has_host()
                && parsed.username().is_empty()
                && parsed.password().is_none()
                && parsed.query().is_none()
                && parsed.fragment().is_none()
                && url.trim() == url
        })
}

/// Keykeeper: with no `FILL_ASSIST_RULES_URL`, the clients' Fill Assist flag
/// is off, even when `EXPERIMENTAL_CLIENT_FEATURE_FLAGS` lists it. Upstream's
/// clients fetch Bitwarden's own feed when the server names none, so the flag
/// is what keeps them from it.
pub fn fill_assist_flag_for_clients(rules_url: &str, feature_states: &mut HashMap<String, bool>) {
    if rules_url.is_empty() {
        feature_states.insert(FILL_ASSIST_FLAG.to_owned(), false);
    }
}

fn extract_url_path(url: &str) -> String {
    match Url::parse(url) {
        Ok(u) => u.path().trim_end_matches('/').to_owned(),
        Err(_) => {
            // We already print it in the method above, no need to do it again
            String::new()
        }
    }
}

fn generate_smtp_img_src(embed_images: bool, domain: &str) -> String {
    if embed_images {
        "cid:".to_owned()
    } else {
        // normalize base_url
        let base_url = domain.trim_end_matches('/');
        format!("{base_url}/vw_static/")
    }
}

fn generate_sso_callback_path(domain: &str) -> String {
    // normalize base_url
    let base_url = domain.trim_end_matches('/');
    format!("{base_url}/identity/connect/oidc-signin")
}

/// Generate the correct URL for the icon service.
/// This will be used within icons.rs to call the external icon service.
fn generate_icon_service_url(icon_service: &str) -> String {
    match icon_service {
        "internal" => String::new(),
        "bitwarden" => "https://icons.bitwarden.net/{}/icon.png".to_owned(),
        "duckduckgo" => "https://icons.duckduckgo.com/ip3/{}.ico".to_owned(),
        "google" => "https://www.google.com/s2/favicons?domain={}&sz=32".to_owned(),
        _ => icon_service.to_owned(),
    }
}

/// Generate the CSP string needed to allow redirected icon fetching
fn generate_icon_service_csp(icon_service: &str, icon_service_url: &str) -> String {
    // We split on the first '{', since that is the variable delimiter for an icon service URL.
    // Everything up until the first '{' should be fixed and can be used as an CSP string.
    let csp_string = match icon_service_url.split_once('{') {
        Some((c, _)) => c.to_owned(),
        None => String::new(),
    };

    // Because Google does a second redirect to there gstatic.com domain, we need to add an extra csp string.
    match icon_service {
        "google" => csp_string + " https://*.gstatic.com/favicon",
        _ => csp_string,
    }
}

/// Convert the old SMTP_SSL and SMTP_EXPLICIT_TLS options
fn smtp_convert_deprecated_ssl_options(smtp_ssl: Option<bool>, smtp_explicit_tls: Option<bool>) -> String {
    if smtp_explicit_tls.is_some() || smtp_ssl.is_some() {
        println!("[DEPRECATED]: `SMTP_SSL` or `SMTP_EXPLICIT_TLS` is set. Please use `SMTP_SECURITY` instead.");
    }
    if smtp_explicit_tls.is_some() && smtp_explicit_tls.unwrap() {
        return "force_tls".to_owned();
    } else if smtp_ssl.is_some() && !smtp_ssl.unwrap() {
        return "off".to_owned();
    }
    // Return the default `starttls` in all other cases
    "starttls".to_owned()
}

pub enum PathType {
    Data,
    IconCache,
    Attachments,
    Sends,
    RsaKey,
    ServerSecret,
}

// Official available feature flags can be found here:
// Server (v2026.2.1): https://github.com/bitwarden/server/blob/0e42725d0837bd1c0dabd864ff621a579959744b/src/Core/Constants.cs#L135
// Client (v2026.2.1): https://github.com/bitwarden/clients/blob/f96380c3138291a028bdd2c7a5fee540d5c98ba5/libs/common/src/enums/feature-flag.enum.ts#L12
// Android (v2026.2.1): https://github.com/bitwarden/android/blob/6902c19c0093fa476bbf74ccaa70c9f14afbb82f/core/src/main/kotlin/com/bitwarden/core/data/manager/model/FlagKey.kt#L31
// iOS (v2026.2.1): https://github.com/bitwarden/ios/blob/cdd9ba1770ca2ffc098d02d12cc3208e3a830454/BitwardenShared/Core/Platform/Models/Enum/FeatureFlag.swift#L7
pub const SUPPORTED_FEATURE_FLAGS: &[&str] = &[
    // Auth Team
    "pm-5594-safari-account-switching",
    "pm-32413-multi-client-password-management",
    // Autofill Team
    "undetermined-cipher-scenario-logic",
    "enable-basic-auth-response",
    "fill-assist-targeting-rules",
    "ssh-agent-v2",
    "windows-desktop-autotype",
    "windows-desktop-autotype-ga",
    // Key Management Team
    "biometrics-sdk-ipc",
    "windows-native-credential-sync",
    // Mobile Team
    "pm-34171-card-scanner",
    // Platform Team
    "pm-30529-webauthn-related-origins",
    // Vault Team
    "pm-32009-new-item-types",
];

/// Keykeeper: the two plain reasons the first sign-up step gives for turning an address down.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NewAccountRefusal {
    /// Sign-ups are off and no email domain is allowed: nobody can make an account here.
    Closed,
    /// Some email domains are allowed, and this address is outside them.
    Address,
}

impl NewAccountRefusal {
    /// What the answer carries as `keykeeperNewAccounts`, for clients that say it in their
    /// own words.
    pub const fn code(self) -> &'static str {
        match self {
            Self::Closed => "closed",
            Self::Address => "address",
        }
    }

    /// The sentence for clients that show the server's own message. It never names the
    /// allowed domains.
    pub const fn message(self) -> &'static str {
        match self {
            Self::Closed => "This server isn't taking new accounts.",
            Self::Address => "New accounts aren't open for that address.",
        }
    }
}

#[derive(Clone, Copy, Serialize)]
pub enum ConfigFileStatus {
    NotFound,
    Loaded,
    Error,
}

impl Config {
    pub async fn load() -> Result<Self, Error> {
        // Loading from env and file
        let env = ConfigBuilder::from_env();
        let (usr, config_file_status) = match ConfigBuilder::from_file().await {
            Ok(Some(usr)) => (usr, ConfigFileStatus::Loaded),
            Ok(None) => (ConfigBuilder::default(), ConfigFileStatus::NotFound),
            Err(e) => {
                println!(
                    "[ERROR] Failed to load configuration from `{}`\n\
                    #####################################################################################\n\
                    # The file seems to exist but might contain invalid JSON or invalid values.         #\n\
                    # Check the syntax and make sure every value is valid and within its allowed range. #\n\
                    # This file is not used until those errors are resolved.                            #\n\
                    #####################################################################################\n\
                {e:?}\n",
                    *CONFIG_FILE
                );
                (ConfigBuilder::default(), ConfigFileStatus::Error)
            }
        };

        // Create merged config, config file overwrites env
        let mut overrides = Vec::new();
        let builder = env.merge(&usr, true, &mut overrides);

        // Fill any missing with defaults
        let config = builder.build();
        if !SKIP_CONFIG_VALIDATION.load(Ordering::Relaxed) {
            validate_config(&config, false)?;
        }

        Ok(Config {
            inner: RwLock::new(Inner {
                rocket_shutdown_handle: None,
                templates: load_templates(&config.templates_folder),
                config,
                _env: env,
                _usr: usr,
                _overrides: overrides,
                _config_file_status: config_file_status,
            }),
        })
    }

    pub async fn update_config(&self, other: ConfigBuilder, ignore_non_editable: bool) -> Result<(), Error> {
        // Remove default values
        //let builder = other.remove(&self.inner.read().unwrap()._env);

        // TODO: Remove values that are defaults, above only checks those set by env and not the defaults
        let mut builder = other;

        // Remove values that are not editable
        if ignore_non_editable {
            builder.clear_non_editable();
        }

        // Serialize now before we consume the builder
        let config_str = serde_json::to_string_pretty(&builder)?;

        // Prepare the combined config
        let mut overrides = Vec::new();
        let config = {
            let env = &self.inner.read().unwrap()._env;
            env.merge(&builder, false, &mut overrides).build()
        };
        validate_config(&config, true)?;

        // Save both the user and the combined config
        {
            let mut writer = self.inner.write().unwrap();
            writer.config = config;
            writer._usr = builder;
            writer._overrides = overrides;
            writer._config_file_status = ConfigFileStatus::Loaded;
        }

        //Save to file
        let operator = storage::operator_for_path(&CONFIG_FILE_PARENT_DIR)?;
        operator.write(&CONFIG_FILENAME, config_str).await?;

        // Invalidate CSS Cache because several config items might have impact on the rendered CSS
        crate::api::invalidate_css_cache();

        Ok(())
    }

    /// Tests whether an email's domain is allowed. A domain is allowed if it
    /// is in signups_domains_whitelist, or if no whitelist is set (so there
    /// are no domain restrictions in effect).
    pub fn is_email_domain_allowed(&self, email: &str) -> bool {
        let e: Vec<&str> = email.rsplitn(2, '@').collect();
        if e.len() != 2 || e[0].is_empty() || e[1].is_empty() {
            warn!("Failed to parse email address '{}'", email.escape_debug());
            return false;
        }
        let email_domain = e[0].to_lowercase();
        let whitelist = self.signups_domains_whitelist();

        whitelist.is_empty() || whitelist.split(',').any(|d| d.trim() == email_domain)
    }

    /// Tests whether signup is allowed for an email address, taking into
    /// account the signups_allowed and signups_domains_whitelist settings.
    pub fn is_signup_allowed(&self, email: &str) -> bool {
        if self.signups_domains_whitelist().is_empty() {
            self.signups_allowed()
        } else {
            // The whitelist setting overrides the signups_allowed setting.
            self.is_email_domain_allowed(email)
        }
    }

    /// Keykeeper: why this server turns down a new account for an address, as far as its
    /// settings and the address's domain say. `None` exactly when `is_signup_allowed` lets
    /// the address through. Nothing is looked up about the address, so the answer is the
    /// same whether or not an account exists for it.
    pub fn new_account_refusal(&self, email: &str) -> Option<NewAccountRefusal> {
        if self.is_signup_allowed(email) {
            None
        } else if self.signups_domains_whitelist().is_empty() {
            Some(NewAccountRefusal::Closed)
        } else {
            Some(NewAccountRefusal::Address)
        }
    }

    /// Tests whether SSO signup is allowed for an email address, taking into
    /// account the sso_signups_allowed and signups_domains_whitelist settings.
    pub fn is_sso_signup_allowed(&self, email: &str) -> bool {
        if self.signups_domains_whitelist().is_empty() {
            self.sso_signups_allowed()
        } else {
            // The whitelist setting overrides the signups_allowed setting.
            self.is_email_domain_allowed(email)
        }
    }

    // The registration link should be hidden if
    //  - Signup is not allowed and email whitelist is empty unless mail is disabled and invitations are allowed
    //  - The SSO is activated and password login is disabled.
    pub fn is_signup_disabled(&self) -> bool {
        (!self.signups_allowed()
            && self.signups_domains_whitelist().is_empty()
            && (self.mail_enabled() || !self.invitations_allowed()))
            || (self.sso_enabled() && self.sso_only())
    }

    /// Tests whether the specified user is allowed to create an organization.
    pub fn is_org_creation_allowed(&self, email: &str) -> bool {
        let users = self.org_creation_users();
        if users.is_empty() || users == "all" {
            true
        } else if users == "none" {
            false
        } else {
            let email = email.to_lowercase();
            users.split(',').any(|u| u.trim() == email)
        }
    }

    pub async fn delete_user_config(&self) -> Result<(), Error> {
        let operator = storage::operator_for_path(&CONFIG_FILE_PARENT_DIR)?;
        operator.delete(&CONFIG_FILENAME).await?;

        // Empty user config
        let usr = ConfigBuilder::default();

        // Config now is env + defaults
        let config = {
            let env = &self.inner.read().unwrap()._env;
            env.build()
        };

        // Save configs
        {
            let mut writer = self.inner.write().unwrap();
            writer.config = config;
            writer._usr = usr;
            writer._overrides = Vec::new();
            writer._config_file_status = ConfigFileStatus::NotFound;
        }

        // Invalidate CSS Cache because several config items might have impact on the rendered CSS
        crate::api::invalidate_css_cache();

        Ok(())
    }

    pub fn private_rsa_key(&self) -> String {
        storage::with_extension(&self.rsa_key_filename(), "pem")
    }
    pub fn mail_enabled(&self) -> bool {
        let inner = &self.inner.read().unwrap().config;
        inner._enable_smtp && (inner.smtp_host.is_some() || inner.use_sendmail)
    }

    pub fn is_webauthn_2fa_supported(&self) -> bool {
        Url::parse(&self.domain()).expect("DOMAIN not a valid URL").domain().is_some()
    }

    /// Tests whether the admin token is set to a non-empty value.
    pub fn is_admin_token_set(&self) -> bool {
        let token = self.admin_token();

        token.is_some() && !token.unwrap().trim().is_empty()
    }

    pub fn opendal_operator_for_path_type(&self, path_type: &PathType) -> Result<opendal::Operator, Error> {
        let path = match path_type {
            PathType::Data => self.data_folder(),
            PathType::IconCache => self.icon_cache_folder(),
            PathType::Attachments => self.attachments_folder(),
            PathType::Sends => self.sends_folder(),
            PathType::RsaKey => storage::parent(&self.private_rsa_key())
                .ok_or_else(|| std::io::Error::other("Failed to get directory of RSA key file"))?,
            // Keykeeper: the server's secret (keykeeper_server_secret).
            PathType::ServerSecret => storage::parent(&self.server_secret_filename())
                .ok_or_else(|| std::io::Error::other("Failed to get directory of the server secret file"))?,
        };

        storage::operator_for_path(&path)
    }

    pub fn render_template<T: serde::ser::Serialize>(&self, name: &str, data: &T) -> Result<String, Error> {
        if self.reload_templates() {
            warn!("RELOADING TEMPLATES");
            let hb = load_templates(CONFIG.templates_folder());
            hb.render(name, data).map_err(Into::into)
        } else {
            let hb = &self.inner.read().unwrap().templates;
            hb.render(name, data).map_err(Into::into)
        }
    }

    pub fn render_fallback_template<T: serde::ser::Serialize>(&self, name: &str, data: &T) -> Result<String, Error> {
        let hb = &self.inner.read().unwrap().templates;
        hb.render(&format!("fallback_{name}"), data).map_err(Into::into)
    }

    pub fn set_rocket_shutdown_handle(&self, handle: rocket::Shutdown) {
        self.inner.write().unwrap().rocket_shutdown_handle = Some(handle);
    }

    pub fn shutdown(&self) {
        if let Ok(mut c) = self.inner.write()
            && let Some(handle) = c.rocket_shutdown_handle.take()
        {
            handle.notify();
        }
    }

    pub fn sso_issuer_url(&self) -> Result<openidconnect::IssuerUrl, Error> {
        validate_internal_sso_issuer_url(&self.sso_authority())
    }

    pub fn sso_redirect_url(&self) -> Result<openidconnect::RedirectUrl, Error> {
        validate_internal_sso_redirect_url(&self.sso_callback_path())
    }

    pub fn sso_master_password_policy_value(&self) -> Option<serde_json::Value> {
        validate_sso_master_password_policy(self.sso_master_password_policy().as_ref()).ok().flatten()
    }

    pub fn sso_scopes_vec(&self) -> Vec<String> {
        self.sso_scopes().split_whitespace().map(str::to_owned).collect()
    }

    pub fn sso_authorize_extra_params_vec(&self) -> Vec<(String, String)> {
        url::form_urlencoded::parse(self.sso_authorize_extra_params().as_bytes()).into_owned().collect()
    }
}

use handlebars::{
    Context, DirectorySourceOptions, Handlebars, Helper, HelperResult, Output, RenderContext, RenderErrorReason,
    Renderable,
};

fn load_templates<P>(path: P) -> Handlebars<'static>
where
    P: AsRef<std::path::Path>,
{
    let mut hb = Handlebars::new();
    // Error on missing params
    hb.set_strict_mode(true);
    // Register helpers
    hb.register_helper("case", Box::new(case_helper));
    hb.register_helper("to_json", Box::new(to_json));
    hb.register_helper("webver", Box::new(webver));
    hb.register_helper("vwver", Box::new(vwver));

    macro_rules! reg {
        ($name:expr) => {{
            let template = include_str!(concat!("static/templates/", $name, ".hbs"));
            hb.register_template_string($name, template).unwrap();
        }};
        ($name:expr, $ext:expr) => {{
            reg!($name);
            reg!(concat!($name, $ext));
        }};
        (@withfallback $name:expr) => {{
            let template = include_str!(concat!("static/templates/", $name, ".hbs"));
            hb.register_template_string($name, template).unwrap();
            hb.register_template_string(concat!("fallback_", $name), template).unwrap();
        }};
    }

    // First register default templates here
    reg!("email/email_header");
    reg!("email/email_footer");
    reg!("email/email_footer_text");

    reg!("email/admin_account_recovery", ".html");
    reg!("email/change_email_existing", ".html");
    reg!("email/change_email_invited", ".html");
    reg!("email/change_email", ".html");
    reg!("email/delete_account", ".html");
    reg!("email/emergency_access_invite_accepted", ".html");
    reg!("email/emergency_access_invite_confirmed", ".html");
    reg!("email/emergency_access_recovery_approved", ".html");
    reg!("email/emergency_access_recovery_initiated", ".html");
    reg!("email/emergency_access_recovery_rejected", ".html");
    reg!("email/emergency_access_recovery_reminder", ".html");
    reg!("email/emergency_access_recovery_timed_out", ".html");
    reg!("email/incomplete_2fa_login", ".html");
    reg!("email/invite_accepted", ".html");
    reg!("email/invite_confirmed", ".html");
    reg!("email/new_device_logged_in", ".html");
    reg!("email/protected_action", ".html");
    reg!("email/pw_hint_none", ".html");
    reg!("email/pw_hint_some", ".html");
    reg!("email/recover_twofactor", ".html");
    reg!("email/register_verify_email", ".html");
    reg!("email/send_2fa_removed_from_org", ".html");
    reg!("email/send_emergency_access_invite", ".html");
    reg!("email/send_org_invite", ".html");
    // Keykeeper
    reg!("email/keykeeper_msp_invite", ".html");
    reg!("email/keykeeper_operator_invite", ".html");
    reg!("email/keykeeper_member_joined", ".html");
    reg!("email/keykeeper_event_stream_paused", ".html");
    reg!("email/keykeeper_plan_reminder", ".html");
    reg!("email/keykeeper_sso_linked", ".html");
    reg!("email/keykeeper_new_device_code", ".html");
    reg!("email/keykeeper_new_device_denied", ".html");
    reg!("email/keykeeper_new_device_waiting", ".html");
    reg!("email/keykeeper_recovery_notice", ".html");
    reg!("email/send_single_org_removed_from_org", ".html");
    reg!("email/smtp_test", ".html");
    reg!("email/sso_change_email", ".html");
    reg!("email/twofactor_email", ".html");
    reg!("email/verify_email", ".html");
    reg!("email/welcome_must_verify", ".html");
    reg!("email/welcome", ".html");

    reg!("admin/base");
    reg!("admin/login");
    reg!("admin/settings");
    reg!("admin/users");
    reg!("admin/organizations");
    reg!("admin/sites");
    reg!("admin/diagnostics");

    reg!("404");

    reg!(@withfallback "scss/vaultwarden.scss");
    reg!("scss/user.vaultwarden.scss");

    // And then load user templates to overwrite the defaults
    // Use .hbs extension for the files
    // Templates get registered with their relative name
    hb.register_templates_directory(path, DirectorySourceOptions::default()).unwrap();

    hb
}

fn case_helper<'reg, 'rc>(
    h: &Helper<'rc>,
    r: &'reg Handlebars<'_>,
    ctx: &'rc Context,
    rc: &mut RenderContext<'reg, 'rc>,
    out: &mut dyn Output,
) -> HelperResult {
    let param =
        h.param(0).ok_or_else(|| RenderErrorReason::Other(String::from("Param not found for helper \"case\"")))?;
    let value = param.value().clone();

    if h.params().iter().skip(1).any(|x| x.value() == &value) {
        h.template().map_or(Ok(()), |t| t.render(r, ctx, rc, out))
    } else {
        Ok(())
    }
}

fn to_json<'reg, 'rc>(
    h: &Helper<'rc>,
    _r: &'reg Handlebars<'_>,
    _ctx: &'rc Context,
    _rc: &mut RenderContext<'reg, 'rc>,
    out: &mut dyn Output,
) -> HelperResult {
    let param = h
        .param(0)
        .ok_or_else(|| RenderErrorReason::Other(String::from("Expected 1 parameter for \"to_json\"")))?
        .value();
    let json = serde_json::to_string(param)
        .map_err(|e| RenderErrorReason::Other(format!("Can't serialize parameter to JSON: {e}")))?;
    out.write(&json)?;
    Ok(())
}

// Configure the web-vault version as an integer so it can be used as a comparison smaller or greater then.
// The default is based upon the version since this feature is added.
static WEB_VAULT_VERSION: LazyLock<semver::Version> = LazyLock::new(|| {
    let vault_version = get_active_web_release();
    // Use a single regex capture to extract version components
    let re = regex::Regex::new(r"(\d{4})\.(\d{1,2})\.(\d{1,2})").unwrap();
    re.captures(&vault_version)
        .and_then(|c| {
            (c.len() == 4).then(|| {
                format!("{}.{}.{}", c.get(1).unwrap().as_str(), c.get(2).unwrap().as_str(), c.get(3).unwrap().as_str())
            })
        })
        .and_then(|v| semver::Version::parse(&v).ok())
        .unwrap_or_else(|| semver::Version::parse("2024.6.2").unwrap())
});

// Configure the Vaultwarden version as an integer so it can be used as a comparison smaller or greater then.
// The default is based upon the version since this feature is added.
static VW_VERSION: LazyLock<semver::Version> = LazyLock::new(|| {
    let vw_version = crate::VERSION.unwrap_or("1.32.5");
    // Use a single regex capture to extract version components
    let re = regex::Regex::new(r"(\d{1})\.(\d{1,2})\.(\d{1,2})").unwrap();
    re.captures(vw_version)
        .and_then(|c| {
            (c.len() == 4).then(|| {
                format!("{}.{}.{}", c.get(1).unwrap().as_str(), c.get(2).unwrap().as_str(), c.get(3).unwrap().as_str())
            })
        })
        .and_then(|v| semver::Version::parse(&v).ok())
        .unwrap_or_else(|| semver::Version::parse("1.32.5").unwrap())
});

handlebars::handlebars_helper!(webver: | web_vault_version: String |
    semver::VersionReq::parse(&web_vault_version).expect("Invalid web-vault version compare string").matches(&WEB_VAULT_VERSION)
);
handlebars::handlebars_helper!(vwver: | vw_version: String |
    semver::VersionReq::parse(&vw_version).expect("Invalid Vaultwarden version compare string").matches(&VW_VERSION)
);

// Keykeeper: the defaults and checks that depend on DOMAIN.
#[cfg(test)]
mod keykeeper_tests {
    use super::*;

    fn built(domain: &str, more: impl FnOnce(&mut ConfigBuilder)) -> ConfigItems {
        let mut builder = ConfigBuilder {
            domain: Some(domain.to_owned()),
            ..ConfigBuilder::default()
        };
        more(&mut builder);
        builder.build()
    }

    /// A whole `Config` with these settings, for the checks that are methods on it.
    fn config(more: impl FnOnce(&mut ConfigBuilder)) -> Config {
        Config {
            inner: RwLock::new(Inner {
                rocket_shutdown_handle: None,
                templates: Handlebars::new(),
                config: built("http://localhost", more),
                _env: ConfigBuilder::default(),
                _usr: ConfigBuilder::default(),
                _overrides: Vec::new(),
                _config_file_status: ConfigFileStatus::NotFound,
            }),
        }
    }

    #[test]
    fn a_refused_new_account_is_told_why_from_the_settings_and_the_domain_alone() {
        use NewAccountRefusal::{Address, Closed};
        let addresses = ["alex@example.com", "alex@EXAMPLE.ORG", "alex@example.net", "alex@sub.example.com", "alex"];

        // Open to everyone: nobody is refused.
        let open = config(|_| {});
        // Closed to everyone: one reason for every address.
        let closed = config(|b| b.signups_allowed = Some(false));
        for address in addresses {
            assert_eq!(open.new_account_refusal(address), None, "{address}");
            assert_eq!(closed.new_account_refusal(address), Some(Closed), "{address}");
        }

        // Some domains allowed: the list decides, whichever way the switch is set.
        for switch in [true, false] {
            let some = config(|b| {
                b.signups_allowed = Some(switch);
                b.signups_domains_whitelist = Some("Example.com, example.org".to_owned());
            });
            assert_eq!(some.new_account_refusal("alex@example.com"), None);
            assert_eq!(some.new_account_refusal("alex@EXAMPLE.ORG"), None);
            for outside in ["alex@example.net", "alex@sub.example.com", "alex"] {
                assert_eq!(some.new_account_refusal(outside), Some(Address), "{outside}");
            }
            // Who gets through is `is_signup_allowed`'s call and nothing else's.
            for address in addresses {
                assert_eq!(some.new_account_refusal(address).is_none(), some.is_signup_allowed(address), "{address}");
            }
        }

        // The words say nothing about which domains are allowed.
        for refusal in [Closed, Address] {
            assert!(!refusal.message().contains("example"), "{}", refusal.message());
            assert!(!refusal.code().contains("example"));
        }
        assert_ne!(Closed.code(), Address.code());
    }

    #[test]
    fn a_public_domain_is_a_global_address_or_a_real_host_name() {
        for public in ["https://vault.passbundle.com", "https://vault.example.com:8443/path", "http://203.0.113.1"] {
            // 203.0.113.0/24 is for documentation, so not global: only the names count here.
            assert_eq!(domain_is_public(public), !public.contains("203.0.113"), "{public}");
        }
        assert!(domain_is_public("https://8.8.8.8"));
        assert!(domain_is_public("https://[2606:4700:4700::1111]"));
        for local in [
            "http://localhost",
            "https://localhost:8443",
            "https://127.0.0.1:8000",
            "https://192.168.1.20",
            "https://[::1]",
            "https://dell.local",
            "https://vault.test",
            "https://pb.home.arpa",
            "https://vault.corp.internal",
            "https://intranet",
            "https://vault.example.",
            "not a url",
        ] {
            assert!(!domain_is_public(local), "{local}");
        }
    }

    #[test]
    fn a_public_https_server_gets_safer_defaults() {
        let hosted = built("https://vault.passbundle.com", |_| {});
        assert!(hosted._domain_public_https);
        assert!(hosted.signups_verify);
        assert_eq!(hosted.user_attachment_limit, Some(HOSTED_STORAGE_KB));
        assert_eq!(hosted.org_attachment_limit, Some(HOSTED_STORAGE_KB));
        assert_eq!(hosted.user_send_limit, Some(HOSTED_STORAGE_KB));

        // What the operator chose stays, and -1 means no limit.
        let chosen = built("https://vault.passbundle.com", |b| {
            b.signups_verify = Some(false);
            b.user_attachment_limit = Some(5);
            b.org_attachment_limit = Some(-1);
        });
        assert!(!chosen.signups_verify);
        assert_eq!(chosen.user_attachment_limit, Some(5));
        assert_eq!(chosen.org_attachment_limit, None);
        assert_eq!(chosen.user_send_limit, Some(HOSTED_STORAGE_KB));

        // A local server keeps upstream's defaults.
        for local in ["https://127.0.0.1:8000", "http://vault.passbundle.com", "https://dell.local"] {
            let config = built(local, |_| {});
            assert!(!config._domain_public_https, "{local}");
            assert!(!config.signups_verify);
            assert_eq!(config.user_attachment_limit, None);
        }
        assert_eq!(built("http://localhost", |b| b.user_send_limit = Some(-1)).user_send_limit, None);
    }

    #[test]
    fn where_plans_are_enforced_the_attachment_default_gives_way_to_the_plan() {
        // No 1 GB for attachments: each plan says how much. Send files keep the server's 1 GB.
        let hosted = built("https://vault.passbundle.com", |b| b.plans_enforced = Some(true));
        assert!(hosted.plans_enforced);
        assert_eq!(hosted.user_attachment_limit, None);
        assert_eq!(hosted.org_attachment_limit, None);
        assert_eq!(hosted.user_send_limit, Some(HOSTED_STORAGE_KB));
        assert!(hosted.signups_verify);

        // A limit the operator chose stays, to cap what a plan gives, and -1 still means none.
        let chosen = built("https://vault.passbundle.com", |b| {
            b.plans_enforced = Some(true);
            b.user_attachment_limit = Some(2048);
            b.org_attachment_limit = Some(0);
            b.user_send_limit = Some(-1);
        });
        assert_eq!(chosen.user_attachment_limit, Some(2048));
        assert_eq!(chosen.org_attachment_limit, Some(0));
        assert_eq!(chosen.user_send_limit, None);
        let unlimited = built("https://vault.passbundle.com", |b| {
            b.plans_enforced = Some(true);
            b.user_attachment_limit = Some(-1);
        });
        assert_eq!(unlimited.user_attachment_limit, None);

        // A local server had no default to give way.
        let local = built("https://127.0.0.1:8000", |b| b.plans_enforced = Some(true));
        assert_eq!(local.user_attachment_limit, None);
        assert_eq!(local.org_attachment_limit, None);
        assert_eq!(local.user_send_limit, None);

        // With plans not enforced, nothing changes: the test above.
        let off = built("https://vault.passbundle.com", |b| b.plans_enforced = Some(false));
        assert_eq!(off.user_attachment_limit, Some(HOSTED_STORAGE_KB));
        assert_eq!(off.org_attachment_limit, Some(HOSTED_STORAGE_KB));
    }

    #[test]
    fn a_public_server_doesnt_start_until_its_ip_header_is_chosen() {
        // The default header on a public address: refused.
        let problem = ip_header_problem(&built("https://vault.passbundle.com", |_| {})).unwrap();
        assert!(problem.contains("CF-Connecting-IP"), "{problem}");
        assert!(ip_header_problem(&built("http://vault.passbundle.com", |_| {})).is_some());
        // Chosen, even the default's name, or turned off: fine.
        for header in ["CF-Connecting-IP", "X-Real-IP", "none"] {
            let config = built("https://vault.passbundle.com", |b| b.ip_header = Some(header.to_owned()));
            assert!(ip_header_problem(&config).is_none(), "{header}");
        }
        // A server on this machine or a private network keeps the default.
        for local in ["http://localhost", "https://127.0.0.1:8000", "https://dell.local"] {
            assert!(ip_header_problem(&built(local, |_| {})).is_none(), "{local}");
        }
    }

    /// A config the server would start with, with its database in a folder that exists.
    fn startable(more: impl FnOnce(&mut ConfigBuilder)) -> ConfigItems {
        built("http://localhost", |b| {
            b.database_url = Some(format!("sqlite://{}/db.sqlite3", env!("CARGO_MANIFEST_DIR")));
            more(b);
        })
    }

    #[test]
    fn push_settings_for_tests_never_go_with_a_public_domain() {
        // DESIGN.md, "Push to phones": on by default, any public host.
        let default = startable(|_| {});
        assert!(default.unified_push_enabled);
        assert_eq!(default.unified_push_allowed_hosts, "");
        assert!(!default.unified_push_test_only_allow_private_addresses);
        assert!(validate_config(&default, false).is_ok());

        let testing = startable(|b| {
            b.unified_push_test_only_allow_private_addresses = Some(true);
            b.unified_push_test_only_ca_file = Some("/tmp/push-ca.pem".to_owned());
        });
        assert!(validate_config(&testing, false).is_ok());
        // The certificate authority only with the setting it's for.
        let ca_alone = startable(|b| b.unified_push_test_only_ca_file = Some("/tmp/push-ca.pem".to_owned()));
        assert!(
            format!("{:?}", validate_config(&ca_alone, false).unwrap_err()).contains("UNIFIED_PUSH_TEST_ONLY_CA_FILE")
        );
        // Never on a public DOMAIN.
        for with_ca in [false, true] {
            let public = built("https://vault.example.com", |b| {
                b.database_url = Some(format!("sqlite://{}/db.sqlite3", env!("CARGO_MANIFEST_DIR")));
                b.ip_header = Some("none".to_owned());
                b.unified_push_test_only_allow_private_addresses = Some(true);
                if with_ca {
                    b.unified_push_test_only_ca_file = Some("/tmp/push-ca.pem".to_owned());
                }
            });
            let refused = format!("{:?}", validate_config(&public, false).unwrap_err());
            assert!(refused.contains("never on a public `DOMAIN`"), "{refused}");
        }

        let hosts = startable(|b| b.unified_push_allowed_hosts = Some("ntfy.sh, push.example.com".to_owned()));
        assert!(validate_config(&hosts, false).is_ok());
        let bad = startable(|b| b.unified_push_allowed_hosts = Some("ntfy.sh, 10.0.0.1".to_owned()));
        assert!(format!("{:?}", validate_config(&bad, false).unwrap_err()).contains("UNIFIED_PUSH_ALLOWED_HOSTS"));
    }

    #[test]
    fn site_rules_come_from_passbundles_feed_by_default_and_a_bad_setting_doesnt_start() {
        let config = startable(|_| {});
        assert_eq!(config.site_rules_feed, "passbundle");
        assert_eq!(config.site_rules_feed_key, "");
        if let Err(e) = validate_config(&config, false) {
            panic!("the default config should start: {e:?}");
        }
        let composite = crate::api::core::keykeeper_site_rules::tests::test_key();
        let key = composite.as_str();
        for (feed, feed_key, starts) in [
            ("https://rules.example.com/", "8bb04e1c1b83dddf311f5bcddf7c50ede3c0802f47ec796e2a131cf41298d9f3", false),
            ("none", "", true),
            ("https://rules.example.com/", key, true),
            ("https://rules.example.com/", "", false),
            ("http://rules.example.com/", key, false),
            ("passbundle", key, false),
            ("rules.example.com", key, false),
        ] {
            let config = startable(|b| {
                b.site_rules_feed = Some(feed.to_owned());
                b.site_rules_feed_key = Some(feed_key.to_owned());
            });
            assert_eq!(validate_config(&config, false).is_ok(), starts, "{feed} {feed_key}");
        }
    }

    #[test]
    fn fill_assist_rules_url_is_empty_by_default_and_the_server_starts() {
        let config = startable(|_| {});
        assert_eq!(config.fill_assist_rules_url, "");
        if let Err(e) = validate_config(&config, false) {
            panic!("the default config should start: {e:?}");
        }
        // Listing the flag without a feed still starts (with a warning).
        let listed = startable(|b| b.experimental_client_feature_flags = Some(FILL_ASSIST_FLAG.to_owned()));
        assert!(validate_config(&listed, false).is_ok());
    }

    #[test]
    fn a_fill_assist_rules_url_someone_sets_keeps_upstreams_checks() {
        for good in
            ["", "https://rules.example.com", "https://rules.example.com/feed/", "https://rules.example.com:8443/v1"]
        {
            assert!(fill_assist_rules_url_is_valid(good), "{good:?}");
            let config = startable(|b| b.fill_assist_rules_url = Some(good.to_owned()));
            assert!(validate_config(&config, false).is_ok(), "{good:?}");
        }
        for bad in [
            " ",
            "not a url",
            "http://rules.example.com",
            "ftp://rules.example.com",
            "https://user:pass@rules.example.com",
            "https://user@rules.example.com",
            "https://rules.example.com/?feed=1",
            "https://rules.example.com/#feed",
            " https://rules.example.com",
            "https://rules.example.com\n",
            "file:///etc/passwd",
        ] {
            assert!(!fill_assist_rules_url_is_valid(bad), "{bad:?}");
            let config = startable(|b| b.fill_assist_rules_url = Some(bad.to_owned()));
            assert!(validate_config(&config, false).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn fill_assist_is_off_for_clients_without_a_rules_feed() {
        let flags = |listed: &str| parse_experimental_client_feature_flags(listed, &FeatureFlagFilter::ValidOnly);

        // No feed: the flag is off, listed or not.
        for listed in ["", FILL_ASSIST_FLAG, "ssh-agent-v2,fill-assist-targeting-rules"] {
            let mut states = flags(listed);
            fill_assist_flag_for_clients("", &mut states);
            assert_eq!(states.get(FILL_ASSIST_FLAG), Some(&false), "{listed:?}");
        }
        // Other flags stay as listed.
        let mut states = flags("ssh-agent-v2,fill-assist-targeting-rules");
        fill_assist_flag_for_clients("", &mut states);
        assert_eq!(states.get("ssh-agent-v2"), Some(&true));

        // A feed: the flag is what the operator listed.
        let mut states = flags(FILL_ASSIST_FLAG);
        fill_assist_flag_for_clients("https://rules.example.com", &mut states);
        assert_eq!(states.get(FILL_ASSIST_FLAG), Some(&true));
        let mut states = flags("");
        fill_assist_flag_for_clients("https://rules.example.com", &mut states);
        assert_eq!(states.get(FILL_ASSIST_FLAG), None);
    }

    #[test]
    fn emails_name_passbundle_unless_the_operator_names_something_else() {
        // An invitation from the admin page ("Join PassBundle"), and every
        // email's sender name.
        let default = config(|_| {});
        assert_eq!(default.invitation_org_name(), "PassBundle");
        assert_eq!(default.smtp_from_name(), "PassBundle");
        let named = config(|b| {
            b.invitation_org_name = Some("Rivera Home".to_owned());
            b.smtp_from_name = Some("Rivera Home".to_owned());
        });
        assert_eq!(named.invitation_org_name(), "Rivera Home");
        assert_eq!(named.smtp_from_name(), "Rivera Home");
    }
}
