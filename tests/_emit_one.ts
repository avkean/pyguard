import { obfuscatePythonCode } from "../lib/obfuscate";
import { writeFileSync } from "fs";
obfuscatePythonCode('print("hi")\n').then((out) => writeFileSync("/tmp/test_stub.py", out));
