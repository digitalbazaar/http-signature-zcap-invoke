/*!
 * Copyright (c) 2019-2025 Digital Bazaar, Inc. All rights reserved.
 */
import {gzipSync} from 'node:zlib';

export const isBrowser = false;

export function base64Encode(bytes) {
  return Buffer.from(bytes.buffer, bytes.offset, bytes.length)
    .toString('base64');
}

export function encodeCapability(capability) {
  return gzipSync(JSON.stringify(capability)).toString('base64url');
}
