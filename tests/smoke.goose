import tls from "..";

fn main() {
    assert(tls::version() == "0.2.0");
    print("smoke ok\n");
}
