when HTTP_REQUEST priority 500 {
    if { [HTTP::path] starts_with "/checkout" } {
        pool /Common/blue
    } else {
        pool /Common/unknown
    }
}
