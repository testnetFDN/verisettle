// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title MandateRegistry
/// @notice On-chain registry of A2A payment terms and settlement attestations
///         for the VeriSettle payment agent (HSK Chain Horizon Hackathon,
///         track: Agent Payments & A2A Settlement on HSP).
///
///         The receiving agent publishes its payment terms off-chain; the
///         payer-side Payment Agent binds them on-chain by storing
///         `keccak256(canonicalTerms)` together with the payee, token, amount
///         and expiry. Before signing an HSP Cart Mandate the Payment Agent
///         calls `verifyTerms` so a mandate can never be issued against terms
///         that differ from what was registered.
///
///         After HSP settles (payment state `payment-finalized`), the agent
///         attests the settlement tx hash against the same terms hash. The
///         pair (termsHash, txHash) is the verifiable settlement record that
///         downstream agents and auditors read.
///
///         No admin keys, no upgradeability: the registry is immutable and
///         self-contained. Registration is permissionless; only the registrar
///         may revoke its own terms.
contract MandateRegistry {
    struct Terms {
        bytes32 termsHash; // keccak256 of the canonical terms payload
        address receiver; // payee agent address (HSP `pay_to`)
        address token; // payment token (e.g. HSK Chain USDC)
        uint256 amount; // atomic units (6 decimals for USDC)
        uint256 expiry; // unix seconds; mandate cannot outlive the terms
        address registrar; // agent that registered the terms
        uint256 registeredAt;
        bool revoked;
    }

    struct Attestation {
        bytes32 txHash; // HSP settlement transaction hash
        address attester; // agent that submitted the attestation
        uint256 attestedAt;
        uint8 status; // HSP payment status observed at attestation
    }

    mapping(bytes32 => Terms) private _terms;
    mapping(bytes32 => Attestation) private _attestations;

    event TermsRegistered(
        bytes32 indexed termsHash,
        address indexed receiver,
        address indexed token,
        uint256 amount,
        uint256 expiry
    );
    event TermsRevoked(bytes32 indexed termsHash, address indexed by);
    event SettlementAttested(
        bytes32 indexed termsHash,
        bytes32 txHash,
        address indexed attester,
        uint8 status
    );

    /// @notice Register (or re-register) a set of payment terms.
    /// @dev `termsHash` is supplied by the caller; the registry never parses
    ///      the terms payload. Re-registering an existing hash overwrites it
    ///      only if the previous entry was revoked, keeping the binding
    ///      append-only for the lifetime of an active term.
    function registerTerms(
        bytes32 termsHash,
        address receiver,
        address token,
        uint256 amount,
        uint256 expiry
    ) external {
        require(termsHash != bytes32(0), "empty terms hash");
        require(receiver != address(0), "zero receiver");
        require(token != address(0), "zero token");
        require(amount > 0, "zero amount");
        require(expiry > block.timestamp, "terms already expired");

        Terms storage existing = _terms[termsHash];
        require(
            existing.termsHash == bytes32(0) || existing.revoked,
            "terms already registered"
        );

        _terms[termsHash] = Terms({
            termsHash: termsHash,
            receiver: receiver,
            token: token,
            amount: amount,
            expiry: expiry,
            registrar: msg.sender,
            registeredAt: block.timestamp,
            revoked: false
        });

        emit TermsRegistered(termsHash, receiver, token, amount, expiry);
    }

    /// @notice Attest that HSP settled the terms with the given tx hash.
    /// @dev Anyone may attest; the attester is recorded for accountability.
    ///      A second attestation for the same terms hash reverts, so each
    ///      terms hash maps to exactly one settlement record.
    function attest(
        bytes32 termsHash,
        bytes32 txHash,
        uint8 status
    ) external {
        require(_terms[termsHash].termsHash != bytes32(0), "unknown terms");
        require(!_terms[termsHash].revoked, "terms revoked");
        require(txHash != bytes32(0), "empty tx hash");
        require(
            _attestations[termsHash].txHash == bytes32(0),
            "already attested"
        );

        _attestations[termsHash] = Attestation({
            txHash: txHash,
            attester: msg.sender,
            attestedAt: block.timestamp,
            status: status
        });

        emit SettlementAttested(termsHash, txHash, msg.sender, status);
    }

    /// @notice Revoke terms before they are settled. Registrar only.
    function revokeTerms(bytes32 termsHash) external {
        Terms storage t = _terms[termsHash];
        require(t.termsHash != bytes32(0), "unknown terms");
        require(t.registrar == msg.sender, "not registrar");
        require(!t.revoked, "already revoked");
        require(
            _attestations[termsHash].txHash == bytes32(0),
            "already settled"
        );
        t.revoked = true;
        emit TermsRevoked(termsHash, msg.sender);
    }

    /// @notice True when the supplied fields match the registered terms.
    /// @dev This is the gate the Payment Agent calls before signing a
    ///      mandate: the HSP `pay_to`, token contract, amount and expiry in
    ///      the Cart Mandate must equal the registered terms.
    function verifyTerms(
        bytes32 termsHash,
        address receiver,
        address token,
        uint256 amount,
        uint256 expiry
    ) external view returns (bool) {
        Terms storage t = _terms[termsHash];
        return
            t.termsHash != bytes32(0) &&
            !t.revoked &&
            t.receiver == receiver &&
            t.token == token &&
            t.amount == amount &&
            t.expiry == expiry;
    }

    function getTerms(bytes32 termsHash)
        external
        view
        returns (Terms memory)
    {
        return _terms[termsHash];
    }

    function getAttestation(bytes32 termsHash)
        external
        view
        returns (Attestation memory)
    {
        return _attestations[termsHash];
    }

    function isSettled(bytes32 termsHash) external view returns (bool) {
        return _attestations[termsHash].txHash != bytes32(0);
    }
}
