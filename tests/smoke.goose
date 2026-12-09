import tls from "..";

fn main() {
    assert(tls::version() == "0.2.2");
    print("smoke ok\n");
}
