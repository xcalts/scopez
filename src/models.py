import pydantic


class CIDR(pydantic.BaseModel):
    type: str = 'cidr'
    cidr: str = ''
    number_of_hosts: int = 0
    visibility: str = ''
    asn_country_code: str = ''
    asn_description: str = ''
    asn_network: str = ''
    geoip_continent: str = ''
    geoip_country: str = ''


class IPV4(pydantic.BaseModel):
    type: str = 'ipv4'
    ipv4: str = ''
    visibility: str = ''
    asn_country_code: str = ''
    asn_description: str = ''
    asn_network: str = ''
    geoip_continent: str = ''
    geoip_country: str = ''
    pingable: bool = False


class FQDN(pydantic.BaseModel):
    type: str = 'fqdn'
    fqdn: str = ''
    is_alias: bool = False
    cname_chain: list[str] = []
    dns_chain: list[str] = []
    hosts_found: bool = False
    is_wildcard_domain: bool = False
    destination_ips: list[IPV4] = []


class URL(pydantic.BaseModel):
    type: str = 'url'
    url: str = ''
    scheme: str = ''
    username: str = ''
    password: str = ''
    port: int = 0
    path: str = ''
    reachable: bool = False
    fqdn: FQDN | None = None
