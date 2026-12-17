use std::net::IpAddr;
use std::path::Path;
use std::time::Duration;
use std::time::SystemTime;

use anyhow::anyhow;
use rcgen::BasicConstraints;
use rcgen::CertificateParams;
use rcgen::DistinguishedName;
use rcgen::DnType;
use rcgen::ExtendedKeyUsagePurpose;
use rcgen::IsCa;
use rcgen::Issuer;
use rcgen::KeyIdMethod;
use rcgen::KeyPair;
use rcgen::KeyUsagePurpose;
use rcgen::SanType;
use x509_parser::oid_registry;
use x509_parser::pem::parse_x509_pem;

use crate::SignatureAlgorithm;
use crate::git;
use crate::gpg;

pub const CERT_PEM: &str = "cert.pem";
pub const KEY_PEM_GPG: &str = "key.pem.gpg";

fn to_distinguished_name(cn: String) -> DistinguishedName {
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, cn);
    dn
}

fn new_certificate_params(
    config: &CertificateConfig,
    expires_in: Duration,
) -> anyhow::Result<(CertificateParams, String)> {
    let mut params = CertificateParams::default();
    let cn = match config {
        CertificateConfig::Root { cn } | CertificateConfig::Client { cn, .. } => {
            params.distinguished_name = to_distinguished_name(cn.clone());
            cn.to_owned()
        }
        CertificateConfig::Server { names, .. } => {
            let cn = names
                .first()
                .cloned()
                .ok_or_else(|| anyhow!("You should supply at least one name"))?;
            params.distinguished_name = to_distinguished_name(cn.clone());
            for name in names.iter() {
                let san = match name.parse::<IpAddr>() {
                    Ok(ip) => SanType::IpAddress(ip),
                    Err(_) => SanType::DnsName(name.parse()?),
                };
                params.subject_alt_names.push(san);
            }
            cn
        }
    };
    let now = SystemTime::now();
    params.not_before = now.into();
    params.not_after = now
        .checked_add(expires_in)
        .ok_or_else(|| anyhow!("Expiration period is too large"))?
        .into();
    params.serial_number = None;
    params.name_constraints = None;
    params.crl_distribution_points = Vec::new();
    params.custom_extensions = Vec::new();
    params.use_authority_key_identifier_extension = false;
    params.key_identifier_method = KeyIdMethod::Sha512;
    match config {
        CertificateConfig::Root { .. } => {
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
            params.extended_key_usages = Vec::new();
        }
        CertificateConfig::Server { .. } | CertificateConfig::Client { .. } => {
            params.is_ca = IsCa::NoCa;
            params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
            params.extended_key_usages = vec![match config {
                CertificateConfig::Server { .. } => ExtendedKeyUsagePurpose::ServerAuth,
                CertificateConfig::Client { .. } => ExtendedKeyUsagePurpose::ClientAuth,
                _ => unreachable!(),
            }];
        }
    }
    Ok((params, cn))
}

pub enum CertificateConfig {
    Root {
        cn: String,
    },
    Server {
        names: Vec<String>,
        parent_cn: String,
    },
    Client {
        cn: String,
        parent_cn: String,
    },
}

impl CertificateConfig {
    const fn kind(&self) -> &'static str {
        match self {
            Self::Root { .. } => "root",
            Self::Client { .. } => "client",
            Self::Server { .. } => "server",
        }
    }
}

pub fn generate(
    store_dir: impl AsRef<Path>,
    config: CertificateConfig,
    signature_algorithm: SignatureAlgorithm,
    expires_in: Duration,
) -> anyhow::Result<()> {
    let signature_algorithm = signature_algorithm.into();
    let kind = config.kind();
    let store_dir = store_dir.as_ref();
    let key_pair = KeyPair::generate_for(signature_algorithm)?;
    let (params, cn) = new_certificate_params(&config, expires_in)?;
    let certificate = match &config {
        CertificateConfig::Root { .. } => params.self_signed(&key_pair)?,
        CertificateConfig::Server { parent_cn, .. }
        | CertificateConfig::Client { parent_cn, .. } => {
            let parent_cn_dir = store_dir.join(parent_cn);
            let parent_key_pem = gpg::decrypt(parent_cn_dir.join(KEY_PEM_GPG))?;
            let parent_cert_pem = fs::read_to_string(parent_cn_dir.join(CERT_PEM))?;
            let parent_key_pair = KeyPair::from_pem(&parent_key_pem)?;
            let issuer = Issuer::from_ca_cert_pem(&parent_cert_pem, &parent_key_pair)?;
            params.signed_by(&key_pair, &issuer)?
        }
    };
    let cn_dir = store_dir.join(&cn);
    let cert_pem_file = cn_dir.join(CERT_PEM);
    let key_pem_gpg_file = cn_dir.join(KEY_PEM_GPG);
    let existing_file = if cert_pem_file.exists() {
        Some(cert_pem_file.as_path())
    } else if key_pem_gpg_file.exists() {
        Some(key_pem_gpg_file.as_path())
    } else {
        None
    };
    if let Some(existing_file) = existing_file {
        println!("File already exists: {}", existing_file.display());
        let overwrite = loop {
            println!("Overwrite? [y/N]");
            let mut answer = String::new();
            std::io::stdin().read_line(&mut answer)?;
            answer = answer.trim().to_lowercase();
            if answer == "y" {
                break true;
            }
            if answer == "n" {
                break false;
            }
        };
        if !overwrite {
            return Err(anyhow!("Not overwriting {}", existing_file.display()));
        }
    }
    fs::create_dir_all(&cn_dir)?;
    fs::write(&cert_pem_file, certificate.pem())?;
    let recipients = gpg::recipients(store_dir)?;
    gpg::encrypt(
        key_pair.serialize_pem().as_bytes(),
        &key_pem_gpg_file,
        recipients,
    )?;
    let commit_message = format!("Adding {kind} certificate {cn:?} to the store");
    git::add_and_commit(
        store_dir,
        [&key_pem_gpg_file, &cert_pem_file],
        &commit_message,
    )?;
    Ok(())
}

pub fn remove(store_dir: impl AsRef<Path>, name: &str) -> anyhow::Result<()> {
    let store_dir = store_dir.as_ref();
    let cn_dir = store_dir.join(name);
    let cert_pem_file = cn_dir.join(CERT_PEM);
    let key_pem_gpg_file = cn_dir.join(KEY_PEM_GPG);
    fs::remove_file(&cert_pem_file).ok_if_not_found()?;
    fs::remove_file(&key_pem_gpg_file).ok_if_not_found()?;
    fs::remove_dir(&cn_dir)?;
    git::remove_and_commit(
        store_dir,
        [&key_pem_gpg_file, &cert_pem_file],
        &format!("Removed {name:?} from the store"),
    )?;
    Ok(())
}

pub fn list(store_dir: impl AsRef<Path>, long: bool) -> anyhow::Result<()> {
    let store_dir = store_dir.as_ref();
    let registry = long.then(|| oid_registry::OidRegistry::default().with_crypto());
    for entry in fs::read_dir(store_dir)? {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let cn_dir = entry.path();
        let cert_pem_file = cn_dir.join(CERT_PEM);
        let key_pem_gpg_file = cn_dir.join(KEY_PEM_GPG);
        if cert_pem_file.exists() && key_pem_gpg_file.exists() {
            let cn = cn_dir.file_name().expect("File name exists").display();
            print!("{cn}");
            if let Some(ref registry) = registry {
                let cert_pem = fs::read_to_string(cn_dir.join(CERT_PEM))?;
                let (_, data) = parse_x509_pem(cert_pem.as_bytes())?;
                let cert = data.parse_x509()?;
                let sig_alg_oid = &cert.signature_algorithm.algorithm;
                let signature_algorithm = registry
                    .get(sig_alg_oid)
                    .map(|entry| entry.sn())
                    .unwrap_or("UNKNOWN");
                print!(" {}", signature_algorithm);
            }
            println!()
        }
    }
    Ok(())
}

trait OkIfNotFound {
    fn ok_if_not_found(self) -> Self;
}

impl OkIfNotFound for std::io::Result<()> {
    fn ok_if_not_found(self) -> Self {
        match self {
            Err(ref e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            other => other,
        }
    }
}
