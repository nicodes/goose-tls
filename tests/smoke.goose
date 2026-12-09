import tls from "..";

fn main() {
    assert(tls::version() == "0.1.1");
    print("smoke ok\n");
}
