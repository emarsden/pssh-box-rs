//! Definitions for PSSH data in the ChinaDRM DRM system.
//
// The ChinaDRM DRM system is documented in recommendation ITU-T J.1041 (03/2025), Digital rights
// management for video and audio content distribution. The ITU J.1040–J.1043 family addresses DRM
// requirements and architecture associated with the Chinese broadcasting and video ecosystem. The
// PSSH data in this system is simply encoded as JSON.
//
// Note that for some reason, ChinaDRM uses the same system ID as the WisePlay DRM system from Huawei.

use std::fmt;
use serde_json::Value;
use serde::{Serialize, Deserialize};
use anyhow::{anyhow, Result};
use crate::ToBytes;


#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChinaDrmPsshData {
    pub json: Value,
}

impl fmt::Debug for ChinaDrmPsshData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ChinaDrmPsshData<{}>", self.json)
    }
}

impl ToBytes for ChinaDrmPsshData {
    fn to_bytes(&self) -> Vec<u8> {
        self.json.to_string().into_bytes()
    }
}

pub fn parse_pssh_data(buf: &[u8]) -> Result<ChinaDrmPsshData> {
    if let Some(beg) = buf.first() {
        if !beg.eq(&b'{') {
            return Err(anyhow!("Expecting JSON format for ChinaDRM PSSH data: {}",
                               String::from_utf8_lossy(buf)));
        }
    }
    if let Some(end) = buf.last() {
        if !end.eq(&b'}') {
            return Err(anyhow!("Expecting JSON format for ChinaDRM PSSH data: {}",
                               String::from_utf8_lossy(buf)));
        }
    }
    let json = serde_json::from_slice(buf)?;
    Ok(ChinaDrmPsshData { json })
}
