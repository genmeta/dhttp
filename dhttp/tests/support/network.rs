use dhttp::{DhttpNetwork, resolve::EndpointAddr};

pub fn loopback_endpoints() -> Vec<EndpointAddr> {
    let mut endpoints: Vec<_> = DhttpNetwork::global()
        .unwrap()
        .active_bindings()
        .unwrap()
        .into_iter()
        .filter(|binding| binding.address.ip().is_loopback())
        .map(|binding| EndpointAddr::direct(binding.address))
        .collect();
    endpoints.sort_unstable();
    endpoints
}
