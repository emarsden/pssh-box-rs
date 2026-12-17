//! Definitions for PSSH data in the WisePlay DRM system.
//
// WisePlay is a DRM system by Huawei, supported by some of their devices (televisions,
// smartphones). It has the same system_id as the ChinaDRM DRM system.
//
// The format is documented at https://developer.huawei.com/consumer/en/doc/hms-guides/wiseplay-clientguide

use std::fmt;
use serde::{Serialize, Deserialize};
use anyhow::Result;
use crate::ToBytes;


#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WisePlayPsshData {
    pub private_data: Vec<u8>,
}

impl fmt::Debug for WisePlayPsshData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "WisePlayPsshData<{:x?}>", self.private_data)
    }
}

impl ToBytes for WisePlayPsshData {
    fn to_bytes(&self) -> Vec<u8> {
        self.private_data.clone()
    }
}

pub fn parse_pssh_data(buf: &[u8]) -> Result<WisePlayPsshData> {
    Ok(WisePlayPsshData { private_data: buf.to_vec() })
}
