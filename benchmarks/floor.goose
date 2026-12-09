// The resident set in pages of a program that links the library and holds one connection: the floor that
// benchmarks/handshake.goose (32 connections) subtracts, so that the library's own static data cancels out and the
// difference over 31 is the inline cost of one connection.
import tls from "..";
import os;

var c0 = tls::ClientConnection { .. };

fn main() {
    var statm: u8[>..] = [];
    read_file("/proc/self/statm", statm);
    var field = 0;
    var v = 0;
    for i in statm.len {
        let c = statm[i];
        if c == ' ' || c == '\n' {
            if field == 1 { break; }
            field++;
            v = 0;
        } else if field == 1 {
            v = v * 10 + (c - '0');
        }
    }
    print("mem_floor_pages ", v + c0.suite, " pages\n");
}
