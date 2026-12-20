// Recognized appliance rejections only. Unclassified output stays inconclusive.
pub const IDS: &[(&str, &str)] = &[
    ("01020056", "Error computing object status"),
    ("01071bf1", "VLAN tag out of range"),
    ("01071176", "LDAP administrator password required"),
    ("01071175", "LDAP administrator DN required"),
    ("01070233", "Wide IP references a missing pool"),
    ("01071af9", "AVR global setting error"),
    ("01020036", "Missing object"),
    ("01020066", "Duplicate request"),
    ("01070734", "Configuration error"),
    ("01070333", "Listener conflict"),
    ("0107149c", "SNI default missing"),
    ("01070147", "Empty SNAT pool"),
    ("01070265", "Deletion blocked by a reference"),
    ("01070277", "Requested item absent"),
    ("0107028a", "Virtual source lacks a prefix"),
    ("01070301", "Pool still used by a virtual server"),
    ("0107030c", "Persistence requires an HTTP profile"),
    ("01070315", "Profile key missing"),
    ("01070320", "SNAT pool still in use"),
    ("01070340", "Rule still references this object"),
    ("01070341", "Virtual references a missing rule"),
    ("01070394", "Rule requires a profile"),
    ("010715bc", "Strict application updates required"),
];
pub fn lookup(code: &str) -> Option<&'static str> {
    IDS.iter().find(|x| x.0 == code).map(|x| x.1)
}
