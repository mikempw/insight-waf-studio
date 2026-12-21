use super::*;
impl Scan<'_, '_> {
    pub(super) fn address_domains(&mut self, i: &Item) {
        for name in ["destination", "address", "members", "origins"] {
            let Some(f) = i.o.fields.get(name) else {
                continue;
            };
            let mut ids = Set::new();
            let mut collect = |s: &str| {
                if let Some((_, tail)) = s.rsplit_once('%') {
                    if let Ok(id) = tail
                        .split([':', '.', '/'])
                        .next()
                        .unwrap_or("")
                        .parse::<u32>()
                    {
                        ids.insert(id);
                    }
                }
            };
            if let Some(v) = f.val() {
                collect(v)
            }
            for (t, sub) in pairs(f.list().unwrap_or_default()) {
                collect(t.word);
                for pair in sub.unwrap_or_default().windows(2) {
                    if pair[0].word == "address" {
                        collect(pair[1].word)
                    }
                }
            }
            for id in ids {
                if let Some(rd) = self.ids.get(&id) {
                    self.out
                        .edges
                        .entry(rd.clone())
                        .or_default()
                        .insert(i.key.into());
                } else if id != 0 {
                    let gone = self.removed_ids.contains(&id);
                    if i.active || gone {
                        self.emit(
                            i,
                            name,
                            "UNKNOWN_RD",
                            &format!("Route domain %{id} was not found. Check bigip_base.conf."),
                            false,
                        )
                    }
                }
            }
        }
    }
    pub(super) fn network(&mut self, i: &Item) {
        let o = i.o;
        match o.kind.as_str() {
            "net vlan" => {
                self.supported(i, &["tag", "customer-tag", "interfaces", "mtu"]);
                for name in ["tag", "customer-tag"] {
                    if let Some(f) = o.fields.get(name) {
                        if name == "customer-tag" && f.val() == Some("none") {
                            continue;
                        }
                        match f.val().and_then(|s|s.parse::<u32>().ok()){
       Some(tag @ 1..=4094)=>{
        if name=="tag"{
         if let Some(other)=self.tags.insert(tag,i.key.to_string()){
          if i.active||self.changed.contains(&other){self.emit(i,name,"SHARED_TAG",&format!("Tag {tag} is also used by {other}. Check interface isolation."),false)}
         }
        }
       },
       Some(4096) if name=="tag"=>self.note(i,name,"VIRTUAL_WIRE","4096 is reserved for virtual-wire VLANs. Verify port forwarding modes.",false),
       _=>self.note(i,name,"VLAN_TAG","Use VLAN tags 1 through 4094. Only a virtual-wire tag can use 4096.",true)
      }
                    }
                }
                if let Some(f) = o.fields.get("interfaces") {
                    if f.list().is_none() && f.val() != Some("none") {
                        self.note(
                            i,
                            "interfaces",
                            "INTERFACES",
                            "Expected a block of interfaces.",
                            false,
                        )
                    }
                    let mut seen = Set::new();
                    for (t, b) in pairs(list(o, "interfaces")) {
                        if !seen.insert(t.word) {
                            self.note(
                                i,
                                "interfaces",
                                "DUPLICATE_INTERFACE",
                                "Repeated interface in this VLAN.",
                                true,
                            )
                        }
                        let opts = b.unwrap_or_default();
                        if opts.iter().any(|x| x.word == "untagged") {
                            if let Some(other) = self.untagged.insert(t.word.to_owned(), i.key.to_owned()) {
                                if i.active || self.changed.contains(&other) {
                                    self.emit(i, "interfaces", "UNTAGGED_CONFLICT",
                                        "Use a different untagged data interface for each VLAN.", true);
                                }
                            }
                        }
                        if opts.iter().any(|x| x.word == "tagged")
                            && opts.iter().any(|x| x.word == "untagged")
                        {
                            self.note(
                                i,
                                "interfaces",
                                "TAG_MODE",
                                "Interface cannot be tagged and untagged in one VLAN.",
                                true,
                            )
                        }
                        if opts
                            .iter()
                            .any(|x| !matches!(x.word, "tagged" | "untagged"))
                        {
                            self.note(
                                i,
                                "interfaces",
                                "INTERFACE_OPTIONS",
                                "Review unmodeled interface options.",
                                false,
                            )
                        }
                    }
                }
                if o.fields.contains_key("mtu")
                    && !val(o, "mtu").is_some_and(|x| x.parse::<u32>().is_ok_and(|v| v > 0))
                {
                    self.note(i, "mtu", "MTU", "Expected a positive numeric MTU.", true)
                }
            }
            "net route-domain" => {
                self.supported(i, &["id", "parent", "strict", "vlans"]);
                let id = val(o, "id").and_then(|s| s.parse::<u16>().ok());
                if id.is_none() {
                    self.note(
                        i,
                        "id",
                        "RD_ID",
                        "A route domain requires a numeric ID in the supported range.",
                        true,
                    )
                }
                if let Some(old) = self
                    .base
                    .get(i.key)
                    .and_then(|o| val(o, "id"))
                    .and_then(|s| s.parse::<u16>().ok())
                {
                    if Some(old) != id {
                        self.note(
                            i,
                            "id",
                            "RD_IMMUTABLE",
                            "An existing route domain ID cannot be changed in place.",
                            true,
                        )
                    }
                }
                self.reference(i, "parent", "net route-domain");
                self.enums(i, &["strict"], &["enabled", "disabled"]);
                if let Some(f) = o.fields.get("vlans") {
                    if f.list().is_none() && f.val() != Some("none") {
                        self.note(
                            i,
                            "vlans",
                            "VLAN_LIST",
                            "Expected a block of VLAN paths.",
                            false,
                        )
                    }
                    for t in list(o, "vlans") {
                        self.link(i, "vlans", "net vlan", t.word, t.line);
                        if let Some(other) = self.vlan_owners.insert(t.word.into(), i.key.into()) {
                            if i.active || self.changed.contains(&other) {
                                self.emit(i,"vlans","VLAN_OWNERSHIP",&format!("VLAN is listed more than once. Check membership in {other}."),false)
                            }
                        }
                    }
                }
            }
            _ => {
                if self.release==Some([17,5,1,6]) && val(o,"allow-service")==Some("none") {
                    self.supported(i,&["address","vlan","allow-service"]);
                }else{
                    self.supported(i,&["address","vlan"]);
                }
                self.reference(i, "vlan", "net vlan");
                self.address_domains(i);
                if !o.fields.contains_key("vlan") {
                    self.note(i, "", "SELF_VLAN", "Self IP lacks an explicit VLAN.", false)
                }
                let valid = val(o, "address")
                    .and_then(|x| x.split_once('/'))
                    .is_some_and(|(addr, p)| {
                        let mut a = addr.split('%');
                        let ip = a.next().unwrap_or("").parse::<std::net::IpAddr>();
                        let rd = a.next().unwrap_or("0").parse::<u16>();
                        a.next().is_none()
                            && rd.is_ok()
                            && ip.is_ok_and(|v| {
                                p.parse::<u8>()
                                    .is_ok_and(|n| n <= if v.is_ipv4() { 32 } else { 128 })
                            })
                    });
                if let Some((host,_))=val(o,"address").and_then(|s|s.split_once('/')){
                    let (addr,rd)=host.split_once('%').unwrap_or((host,"0"));
                    if let (Ok(ip),Ok(domain))=(addr.parse(),rd.parse()) {
                        if let Some(other)=self.self_ips.insert((ip,domain),i.key.to_owned()){
                            if i.active||self.changed.contains(&other){
                                self.emit(i,"address","DUPLICATE_SELF_IP","Another self IP uses this address in the same route domain. Assign a unique address.",true);
                            }
                        }
                    }
                }
                if !valid {
                    self.note(
                        i,
                        "address",
                        "SELF_ADDRESS",
                        "Expected an IP address with a valid prefix length.",
                        false,
                    )
                }
            }
        }
    }
}
