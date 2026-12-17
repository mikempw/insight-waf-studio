# Run the sandbox event body against fixed Tcl stubs without a device.
proc when {event args} {set ::events($event) [lindex $args end]}
namespace eval static {}
namespace eval ASM {
    proc status {} {return allowed}
    proc violation_data {} {return {test synthetic}}
    proc violation {arg} {
        if {$arg ne "names" || $::names eq "unsupported"} {error unsupported}
        return $::names
    }
}
namespace eval HSL {
    proc open {args} {return session}
    proc send {handle data} {set ::out $data}
}
proc b64encode {v} {return [binary encode base64 $v]}
source [file join [file dirname [info script]] .. replay irules sandbox-evidence-violations.tcl.in]
eval $events(RULE_INIT)
set ir3_valid 1
set ir3_session [string repeat 1 32]
set ir3_case [string repeat 2 32]
set ir3_run [string repeat 3 32]
set ir3_lane baseline
foreach {names expected} {
    {} {}
    {VIOL_URL VIOL_ATTACK_SIGNATURE VIOL_URL} VIOL_ATTACK_SIGNATURE,VIOL_URL
    {VIOL_URL hidden} -
    unsupported -
    {VIOL_URL VIOL_METHOD VIOL_FILETYPE VIOL_JSON_FORMAT VIOL_JSON_SCHEMA} -
} {
    set out ""
    eval $events(ASM_REQUEST_DONE)
    if {![string match "*\"violations\":\"$expected\"*" $out] || [string first hidden $out] != -1} {
        error "Unexpected violation evidence"
    }
}
puts "Sandbox event formatting passed"
