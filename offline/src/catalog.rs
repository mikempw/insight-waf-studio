// Suggestions are advisory. Never use message text to turn a review into a pass.
use super::*;
pub(crate) fn explain(f: &mut Value) {
    let code = lab::get(f, "code");
    let msg = lab::get(f, "message");
    let advice=match code{
 "TRANSACTION" if msg=="Object already exists at this step."||msg=="Collection entry already exists."=>{
  f["f5_reference"]=json!({"message_id":"01020066","document":"F5 BIG-IP 14.1 release notes","basis":"analogous duplicate request"});
  "Check the partition and previous commands. Modify the existing declaration or choose a distinct name."},
 "TRANSACTION" if msg=="Object does not exist at this step."=>{
  f["f5_reference"]=json!({"message_id":"01020036","document":"F5 BIG-IP 17.5.1.8 release notes","basis":"analogous missing object"});
  "Load the partition export and check the full object path. Create dependencies before referencing them."},
 "UNRESOLVED"|"INTERMEDIATE_POOL"|"INTERMEDIATE_REFERENCE"=>"Check the dependency path and partition. Load companion files and create referenced objects first.",
 "REMOVED_DEPENDENCY"=>"Move or remove every consumer before deleting its dependency.",
 "LISTENER_CONFLICT"=>"Compare the destination, port, protocol, VLAN and source scope of both listeners. Resolve the overlap.",
 "SNI_MISSING_DEFAULT"=>"Review the client SSL profiles on this virtual server and select a single appropriate SNI default.",
 "PORT"=>"Use a supported service name or a valid numeric port.",
 "ADDRESS_CONFLICT"|"MEMBER_ADDRESS"|"NODE_ADDRESS"|"ADDRESS"=>"Compare the node and member addresses including route domain. Check for duplicate addresses.",
 "ROLLBACK_INCOMPLETE"|"ROLLBACK_REQUIRED"|"UNDO_FAILED"=>"Inspect the residual objects. Restore the original members, settings and references, then replay the full inverse.",
 "UNKNOWN_RD"=>"Load the network companion and verify route-domain IDs and VLAN assignments.",
 "FIRST_USE_RESIDUE"=>"Check a complete running export. If the entry is absent, rehearse full baseline recovery on a matching isolated VE before considering this change.",
 "TRANSACTION" if msg.contains("after first use") || msg.contains("SSLO provisioning is absent")=>"This command is unsupported offline. Check the full baseline and rehearse recovery on a matching isolated VE.",
 "TRANSACTION"=>"Inspect this command and earlier edits to the same object. Verify supported syntax and rerun from the original baseline.",
 "DELETIONS"=>"Check the missing declarations against a complete export before accepting removals.",
 "COLLECTION_MERGE"=>"Use explicit TMSH collection actions and verify the resulting member list.",
 "VERSION_SNI_GATEWAY"=>"Review HTTP/2 gateway and SNI compatibility on the target TMOS release.",
 "CANCELLED"=>"The transaction was discarded. Submit only after reviewing its staged commands.",
 _=>return
 };
    f["remediation"] = json!(advice)
}
pub(crate) fn annotate(r: &mut Value) {
    if let Some(a) = r["findings"].as_array_mut() {
        for f in a {
            explain(f)
        }
    }
}
