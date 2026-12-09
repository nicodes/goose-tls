import tls from "..";

fn main() {
    assert(tls::version() == "0.2.1");
    print("smoke ok\n");
}
