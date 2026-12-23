// Copyright 2026 RustFS Team
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Model stream retirement at the RPC frame boundary, without TLS or HTTP/2.
#![cfg(feature = "turmoil-sim")]

use rustfs_dst_runtime::network::RpcFrame;
use rustfs_dst_runtime::turmoil_net::{
    TurmoilConfig, build_turmoil_sim, read_frame, turmoil_rpc_call, write_frame,
};
use std::time::Duration;
use tokio::io::AsyncReadExt;
use turmoil::net::{TcpListener, TcpStream};

#[test]
fn retired_control_stream_requires_a_fresh_dial() {
    for seed in 0..32 {
        let mut sim = build_turmoil_sim(&TurmoilConfig {
            seed,
            ..Default::default()
        });
        sim.host("peer", || async {
            let listener = TcpListener::bind(("0.0.0.0", 9000)).await?;
            for generation in [1, 2] {
                let (mut socket, _) = listener.accept().await?;
                assert_eq!(read_frame(&mut socket).await?.method, "open");
                write_frame(&mut socket, &RpcFrame::new("ready", vec![generation])).await?;
                if generation == 1 {
                    assert_eq!(read_frame(&mut socket).await?.method, "rotate");
                    write_frame(&mut socket, &RpcFrame::new("aborted", "tls-retired")).await?;
                }
            }
            Ok(())
        });
        sim.client("reader", async {
            let addr = "peer:9000";
            let mut old = TcpStream::connect(addr).await?;
            write_frame(&mut old, &RpcFrame::new("open", "")).await?;
            let ready = read_frame(&mut old).await?;
            assert_eq!(ready.method, "ready");
            assert_eq!(&ready.payload[..], &[1]);
            write_frame(&mut old, &RpcFrame::new("rotate", "")).await?;
            let end = read_frame(&mut old).await?;
            assert_eq!(end.method, "aborted");
            assert_eq!(end.payload, "tls-retired");
            assert_eq!(old.read(&mut [0]).await?, 0);
            let next =
                turmoil_rpc_call(addr, RpcFrame::new("open", ""), Duration::from_secs(1)).await?;
            assert_eq!(next.method, "ready");
            assert_eq!(&next.payload[..], &[2]);
            Ok(())
        });
        sim.run().unwrap_or_else(|err| panic!("seed {seed}: {err}"));
    }
}
