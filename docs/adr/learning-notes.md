# PQAI Ethereum & AI Engineering Learning Notes

## 1. AI System Architecture
* **Deterministic vs. Non-Deterministic Code:** Deterministic code (traditional Python/TS, regex, AST parsers, database queries) always produces the exact same output for a given input at zero token cost. Non-deterministic code (LLM calls) relies on probabilities and is reserved for semantic reasoning, classification, and summarization.
* **Static Analysis "Sinks":** A sink is the exact line of code where sensitive or risky operations execute (such as a cryptographic verification call). Deterministic scanners locate sinks and slice surrounding context windows so LLMs do not suffer from context rot.
* **Pydantic & Structured Outputs:** Pydantic is an open-source Python data-validation library. Defining a Pydantic `BaseModel` forces an LLM to return valid JSON matching exact field names and types, eliminating unstructured conversational hallucinations.
* **Domain-Specific Enums:** Restricting schema fields to hardcoded Ethereum categories (e.g., `AUTH_SIGNER`, `ZK_PROOF`) prevents the LLM from inventing vague or inconsistent labels.

## 2. Ethereum & Post-Quantum Cryptography
* **EOA (Externally Owned Account):** A standard user wallet controlled by a single private key (e.g., MetaMask), unlike a smart contract wallet (e.g., Safe) controlled by code.
* **ECDSA & `ecrecover`:** ECDSA (Elliptic Curve Digital Signature Algorithm) proves wallet ownership using secp256k1 keys. `ecrecover` is a built-in Solidity function that takes a message hash and signature `(v, r, s)` and returns the signer's public Ethereum address.
* **EVM Precompile Addresses:** Reserved shortcut addresses (`0x01` through `0x11`) that execute heavy cryptographic math directly in fast native node client code (Go/Rust/C++) rather than slow EVM bytecode. Key precompiles include `0x01` (`ecRecover`), `0x05` (`modexp` for RSA), and `0x06`–`0x08` (`bn256` elliptic curve operations).
* **Elliptic Curve Pairings:** A specialized math operation mapping two elliptic curve points to a third target group. Smart contracts call pairing precompiles (`0x06`–`0x08`) to verify Zero-Knowledge proofs (ZK-SNARKs) on-chain.
* **Asymmetric vs. Symmetric Quantum Risk:** Asymmetric cryptography uses public/private key pairs whose algebraic structure can be broken by a quantum computer running Shor's algorithm to derive private keys from exposed public keys. Symmetric primitives (like `keccak256` hashes) lack this algebraic trapdoor and remain secure against quantum attacks (Grover's algorithm) simply by using larger bit lengths.

## 3. Target Repositories for Golden Dataset
* **OpenZeppelin (`OpenZeppelin/openzeppelin-contracts`):** `contracts/utils/cryptography/ECDSA.sol`, `SignatureChecker.sol`, `P256.sol`, `RSA.sol`, and `contracts/token/ERC20/extensions/ERC20Permit.sol`.
* **Safe (`safe-global/safe-smart-account`):** `contracts/Safe.sol` (`checkSignatures` / `checkNSignatures`) and `contracts/handler/CompatibilityFallbackHandler.sol`.
