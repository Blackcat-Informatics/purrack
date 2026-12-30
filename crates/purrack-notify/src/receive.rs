// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The connection of a channel: what the host supplies, and the events read from it.

use core::fmt;
use core::iter::FusedIterator;

use crate::{Channel, DecodeError, Event, decode};

/// The one channel type in which the receiver makes a connection that this crate reads.
const WEB_SOCKET: &str = "WebSocketChannel2023";

/// Opens the connections of channels. The host implements it.
pub trait Connector {
    /// An open connection.
    type Connection: Connection;

    /// Open a WebSocket connection to `url`, which is a `wss` URL, and complete its handshake.
    ///
    /// The host bounds the time that it waits. It keeps `url` out of its errors and logs,
    /// because the URL alone can give access to the channel.
    ///
    /// # Errors
    /// [`Unconnected`] if there is no connection. The crate does not try again.
    fn connect(&self, url: &str) -> Result<Self::Connection, Unconnected>;
}

impl<C: Connector + ?Sized> Connector for &C {
    type Connection = C::Connection;

    fn connect(&self, url: &str) -> Result<Self::Connection, Unconnected> {
        (**self).connect(url)
    }
}

/// An open connection, which gives messages until it ends. Its host closes it on drop.
pub trait Connection {
    /// Wait for the next text message, and give `None` when the server closed the connection
    /// in the regular way.
    ///
    /// The host answers pings itself, and it bounds the length of a message and the time that
    /// it waits for a server that shows no sign of life.
    ///
    /// # Errors
    /// The reason, as text without the URL, if the connection failed. A message that is not
    /// text is such a failure, since the channel type defines none.
    fn receive(&mut self) -> Result<Option<String>, String>;
}

/// Why the host opened no connection.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Unconnected {
    /// The server was not reached or refused the handshake.
    Refused {
        /// The reason of the host, without the URL.
        reason: String,
    },
    /// The host has no clock, so it cannot bound the time that it waits.
    NoClock,
}

impl fmt::Display for Unconnected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused { reason } => write!(f, "the connection is refused: {reason}"),
            Self::NoClock => f.write_str("the host has no clock to bound the connection"),
        }
    }
}

impl core::error::Error for Unconnected {}

/// Why [`Channel::connect`] gives no messages.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConnectError {
    /// The receiver does not connect to a channel of this type, or not in a way that this
    /// crate reads. The host was not asked.
    ChannelType {
        /// The type of the channel.
        channel_type: String,
    },
    /// The channel has no `receiveFrom`, or it is not a `wss` URL that a connection can use.
    /// The host was not asked. The text does not repeat the URL.
    Address,
    /// The host opened no connection.
    Host(Unconnected),
}

impl fmt::Display for ConnectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ChannelType { channel_type } => {
                write!(
                    f,
                    "a channel of type {channel_type:?} has no connection to read"
                )
            }
            Self::Address => f.write_str("the channel has no valid wss address to receive from"),
            Self::Host(_) => f.write_str("the host opened no connection"),
        }
    }
}

impl core::error::Error for ConnectError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Host(error) => Some(error),
            _ => None,
        }
    }
}

/// Why [`Messages`] gives no event in one place.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReceiveError {
    /// One message does not decode. The messages after it are still read.
    Message(DecodeError),
    /// The connection failed, and this is the last item. Events can have been lost.
    Connection {
        /// The reason of the host.
        reason: String,
    },
}

impl fmt::Display for ReceiveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Message(_) => f.write_str("a notification message does not decode"),
            Self::Connection { reason } => write!(f, "the connection failed: {reason}"),
        }
    }
}

impl core::error::Error for ReceiveError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Message(error) => Some(error),
            Self::Connection { .. } => None,
        }
    }
}

/// The events of one connection, in the order in which they arrive. Each step waits for a
/// message. The iterator ends when the server closes the connection or after a failure of it.
#[derive(Debug)]
pub struct Messages<C> {
    connection: Option<C>,
}

impl Channel {
    /// Connect to this channel through `host` and read its events.
    ///
    /// Only a `WebSocketChannel2023` has such a connection. The crate does not connect again
    /// when it ends: the caller decides whether to connect or to subscribe again.
    ///
    /// # Errors
    /// [`ConnectError::ChannelType`] and [`ConnectError::Address`] before the host is asked,
    /// and [`ConnectError::Host`] if the host opens no connection.
    pub fn connect<C: Connector>(&self, host: C) -> Result<Messages<C::Connection>, ConnectError> {
        if self.channel_type != WEB_SOCKET {
            return Err(ConnectError::ChannelType {
                channel_type: self.channel_type.clone(),
            });
        }
        let url = self.receive_from.as_deref().filter(|url| is_wss(url));
        let connection = host
            .connect(url.ok_or(ConnectError::Address)?)
            .map_err(ConnectError::Host)?;
        Ok(Messages {
            connection: Some(connection),
        })
    }
}

impl<C: Connection> Iterator for Messages<C> {
    type Item = Result<Event, ReceiveError>;

    fn next(&mut self) -> Option<Self::Item> {
        match self.connection.as_mut()?.receive() {
            Ok(Some(text)) => Some(decode(&text).map_err(ReceiveError::Message)),
            Ok(None) => {
                self.connection = None;
                None
            }
            Err(reason) => {
                self.connection = None;
                Some(Err(ReceiveError::Connection { reason }))
            }
        }
    }
}

impl<C: Connection> FusedIterator for Messages<C> {}

/// Whether `url` is a `wss` URL with a host, without userinfo and without the fragment that
/// RFC 6455, section 3, forbids.
fn is_wss(url: &str) -> bool {
    url.strip_prefix("wss://").is_some_and(|rest| {
        let authority = rest.split(['/', '?']).next().unwrap_or_default();
        !authority.is_empty()
            && !authority.starts_with(':')
            && !authority.contains('@')
            && rest
                .bytes()
                .all(|byte| byte.is_ascii_graphic() && byte != b'#')
    })
}
