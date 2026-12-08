import tls from "..";

fn main() {
    assert(tls::version() == "0.1.0");
    print("smoke ok\n");
}
