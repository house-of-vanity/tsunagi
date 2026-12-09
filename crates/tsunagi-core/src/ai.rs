//! Public metadata and the provider boundary for the separately versioned AI stream.
use crate::NetworkId;
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use std::{future::Future, pin::Pin};
use tokio::sync::mpsc;

/// Identifies only the encoding of inference requests and streamed replies.
pub const ALPN: &[u8] = b"tsunagi/ai/1";

/// Display badge of an endpoint. It grants no permissions.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum EndpointBadge {
    /// HTTP API, including loopback providers.
    Remote,
    /// Locally configured CLI.
    Local,
}

/// The only provider metadata sent in control announcements.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PublishedEndpoint {
    /// Owner-assigned routing identity, stable across edits.
    pub id: [u8; 16],
    /// Human-readable label.
    pub name: String,
    /// Presentation hint.
    pub badge: EndpointBadge,
}

impl PublishedEndpoint {
    /// Validate public metadata before exposing it in a catalog.
    pub fn valid(&self) -> bool {
        !self.name.trim().is_empty()
            && self.name.len() <= crate::config::AI_NAME_LIMIT
            && !self.name.chars().any(char::is_control)
    }
}

/// A request for an owner-selected provider. Its address and credentials never travel.
#[derive(Clone, Serialize, Deserialize)]
pub enum AiCall {
    /// Fetch current model ids.
    Models {
        /// Stable publisher-local endpoint id.
        endpoint: [u8; 16],
    },
    /// A complete OpenAI chat request, passed unchanged to the adapter.
    Chat {
        /// Stable publisher-local endpoint id.
        endpoint: [u8; 16],
        /// JSON with upstream model id and conversation.
        json: Vec<u8>,
    },
}

impl AiCall {
    /// Endpoint targeted by this operation.
    pub fn endpoint(&self) -> [u8; 16] {
        match self {
            Self::Models { endpoint } | Self::Chat { endpoint, .. } => *endpoint,
        }
    }
}

/// One bounded response stream. Dropping the reader cancels the provider.
pub struct AiReply {
    /// HTTP status code.
    pub status: u16,
    /// JSON or event stream.
    pub content_type: String,
    /// Ordered, backpressured chunks.
    pub body: mpsc::Receiver<Result<Bytes, String>>,
}

/// Future resolving once headers become available.
pub type ReplyFuture<'a> = Pin<Box<dyn Future<Output = Result<AiReply, String>> + Send + 'a>>;

/// Provider implementation installed by an embedding application.
pub trait AiHost: Send + Sync + std::fmt::Debug + 'static {
    /// Current, bounded publication snapshot for just this network.
    fn published(&self, network: NetworkId) -> Vec<PublishedEndpoint>;
    /// Execute against the locally configured provider. Recheck publication at admission.
    fn call(&self, network: NetworkId, request: AiCall) -> ReplyFuture<'_>;
}
