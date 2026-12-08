import util from '@ohos.util';
import fs from '@ohos.file.fs';
import Want from '@ohos.app.ability.Want';

export const BUNDLE: string = 'zone.routeforge.clashnext';
export const VPN_WANT: Want = { bundleName: BUNDLE, abilityName: 'ClashNextVpn' };
export const PROFILE = '/profile.yaml';
export const OBSERVATION = '/vpn-observation.txt';
const MAX_BYTES: number = 8 * 1024 * 1024;

export function readProfile(path: string): ArrayBuffer {
  const file = fs.openSync(path, fs.OpenMode.READ_ONLY);
  try {
    const size = fs.statSync(file.fd).size;
    if (size < 1 || size > MAX_BYTES) {
      throw new Error('Choose a nonempty profile of at most 8 MiB.');
    }
    const data = new ArrayBuffer(size);
    if (fs.readSync(file.fd, data) !== size || fs.readSync(file.fd, new ArrayBuffer(1)) !== 0) {
      throw new Error('Profile changed during import.');
    }
    return data;
  } finally {
    fs.closeSync(file);
  }
}

// Both abilities use the entry module's sandbox. Rename publishes a complete file.
export function replaceFile(path: string, data: ArrayBuffer | string): void {
  const temp = path + '.tmp';
  try {
    const file = fs.openSync(temp, fs.OpenMode.CREATE | fs.OpenMode.TRUNC | fs.OpenMode.WRITE_ONLY);
    try {
      const bytes = typeof data === 'string' ? new util.TextEncoder().encodeInto(data).buffer : data;
      if (fs.writeSync(file.fd, bytes) !== bytes.byteLength) {
        throw new Error('Incomplete private file write.');
      }
    } finally {
      fs.closeSync(file);
    }
    fs.renameSync(temp, path);
  } finally {
    if (fs.accessSync(temp)) {
      fs.unlinkSync(temp);
    }
  }
}
