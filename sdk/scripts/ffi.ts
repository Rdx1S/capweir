// Bridge for Foundry tests: `vm.ffi(["node", "../sdk/scripts/ffi.ts", <command>, ...args])`.
// Every command prints a single 0x-prefixed hex string, which forge decodes into bytes.
import { type Address, type Hex, encodeAbiParameters } from 'viem';
import { freezeDigest, initiateDigest, recoverDigest } from '../src/messages.ts';
import { generatePQKeyPair, pqOwnerDigest, signPQ } from '../src/pq.ts';
import { type OwnerSignature, packSafeSignatures } from '../src/safe.ts';

const [command, ...args] = process.argv.slice(2);

function run(): Hex {
  switch (command) {
    case 'keygen': {
      // keygen <seed48Hex> -> abi.encode(bytes32 publicKey, bytes secretKey)
      const { publicKey, secretKey } = generatePQKeyPair(args[0] as Hex);
      return encodeAbiParameters([{ type: 'bytes32' }, { type: 'bytes' }], [publicKey, secretKey]);
    }
    case 'sign':
      // sign <secretKeyHex> <message32Hex> [deterministic] -> signature
      return signPQ(args[0] as Hex, args[1] as Hex, { deterministic: args[2] === 'deterministic' });
    case 'owner-digest':
      // owner-digest <chainId> <pqOwner> <hash> -> bytes32
      return pqOwnerDigest({ chainId: BigInt(args[0]), pqOwner: args[1] as Address, hash: args[2] as Hex });
    case 'freeze-digest':
    case 'initiate-digest':
    case 'recover-digest': {
      // <command> <chainId> <module> <safe> <nonce> <deadline> -> bytes32
      const message = {
        chainId: BigInt(args[0]),
        module: args[1] as Address,
        safe: args[2] as Address,
        nonce: BigInt(args[3]),
        deadline: BigInt(args[4]),
      };
      if (command === 'freeze-digest') return freezeDigest(message);
      return command === 'initiate-digest' ? initiateDigest(message) : recoverDigest(message);
    }
    case 'pack': {
      // pack <signer> <ecdsa|contract> <data> [<signer> <kind> <data> ...] -> packed Safe signatures
      const signatures: OwnerSignature[] = [];
      for (let i = 0; i + 2 < args.length; i += 3) {
        signatures.push({ signer: args[i] as Address, kind: args[i + 1] as OwnerSignature['kind'], data: args[i + 2] as Hex });
      }
      return packSafeSignatures(signatures);
    }
    default:
      throw new Error(`unknown command: ${command}`);
  }
}

process.stdout.write(run());
