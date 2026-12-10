import { native } from "ziran";

export interface KeyPair {
  publicKey: string;
  privateKey: string;
}

export type Failure = { ok: false; error: string };
export type Generated = { ok: true; keys: KeyPair } | Failure;
export type PublicKey = { ok: true; publicKey: string } | Failure;
export type SharedSecret = { ok: true; sharedSecret: string } | Failure;

export const generate: () => Generated = native("x25519.generate");
export const publicKey: (privateKey: string) => PublicKey = native("x25519.publicKey");
export const sharedSecret: (privateKey: string, peerPublicKey: string) => SharedSecret =
  native("x25519.sharedSecret");
