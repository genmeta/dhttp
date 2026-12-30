use dhttp::{CertificateDer, DHTTP_ROOT_CA_DER, NameServices};
use dquic::{Dock, RootCerts, dbasis::EndpointAddr};
use std::net::{SocketAddrV4, SocketAddrV6};

#[tokio::test]
async fn stun_uses_name_service_addresses_for_both_families() {
    RootCerts::set([CertificateDer::from(DHTTP_ROOT_CA_DER)]).unwrap();
    let v4: SocketAddrV4 = "127.0.0.1:20002".parse().unwrap();
    let v6: SocketAddrV6 = "[::1]:20002".parse().unwrap();
    let next4: SocketAddrV4 = "127.0.0.1:20003".parse().unwrap();
    NameServices::global().unwrap().insert(
        "nat.genmeta.net:20002",
        [v4.into(), v6.into(), next4.into()]
            .into_iter()
            .map(EndpointAddr::direct),
    );
    dhttp::init().await.unwrap();
    tokio::task::yield_now().await;
    let stun = Dock::global().topology().stun();
    assert_eq!(&*stun.stun_servers4(), &[v4, next4]);
    assert_eq!(&*stun.stun_servers6(), &[v6]);
    dhttp::shutdown().await.unwrap();
}
