import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

// Isolate all safety-net home/log lookups from the real user profile during tests.
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'alma-csn-suite-'));
process.env.CC_SAFETY_NET_HOME = path.join(root, 'cc-home');
process.env.CC_SAFETY_NET_AUDIT_HOME = path.join(root, 'audit-home');
process.env.HOME = path.join(root, 'home');
process.env.USERPROFILE = path.join(root, 'userprofile');
process.env.APPDATA = path.join(root, 'appdata');
