#![forbid(unsafe_code)]

fn main() -> anyhow::Result<()> {
    let _proxy_addr = hyperion_core::protocol::DEFAULT_PROXY_ADDR;
    let _control_addr = hyperion_proxy::core::protocol::DEFAULT_CONTROL_ADDR;
    Ok(())
}
