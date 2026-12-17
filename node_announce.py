"""
YadaCoin Open Source License (YOSL) v1.1

Copyright (c) 2017-2025 Matthew Vogel, Reynold Vogel, Inc.

This software is licensed under YOSL v1.1 – for personal and research use only.
NO commercial use, NO blockchain forks, and NO branding use without permission.

For commercial license inquiries, contact: info@yadacoin.io

Full license terms: see LICENSE.txt in this repository.
"""

"""
Handlers for announcing nodes to the blockchain
"""

import hashlib
import hmac
import json
import os
from datetime import datetime, timezone

from yadacoin.core.chain import CHAIN
from yadacoin.core.nodeannouncement import NodeAnnouncement
from yadacoin.core.transaction import (
    InvalidTransactionException,
    InvalidTransactionSignatureException,
    MissingInputTransactionException,
    Output,
    Transaction,
)
from yadacoin.decorators.jwtauth import jwtauthwallet
from yadacoin.enums.peertypes import PEER_TYPES
from yadacoin.http.base import BaseHandler


@jwtauthwallet
class NodeAnnounceHandler(BaseHandler):
    """Display and process node announcements to the blockchain.

    Requires a valid JWT wallet token (Bearer) for all requests.
    """

    def get_template_path(self):
        return os.path.join(os.path.dirname(__file__), "templates")

    async def get(self):
        """Display the node announcement form with current node config."""
        try:
            # Only accessible if node mode is enabled and peer is configured
            if not hasattr(self.config, "peer") or not self.config.peer:
                self.set_status(400)
                return self.render_as_json(
                    {
                        "status": "error",
                        "message": "Node not configured. This endpoint requires NODE mode enabled.",
                    }
                )

            peer = self.config.peer

            # Gather identity info
            identity = {
                "username": peer.identity.username if peer.identity else "",
                "public_key": peer.identity.public_key if peer.identity else "",
                "username_signature": (
                    peer.identity.username_signature if peer.identity else ""
                ),
            }

            # Determine SSL / HTTP defaults
            ssl_is_valid = hasattr(self.config, "ssl") and bool(
                self.config.ssl.is_valid()
            )
            ssl_port = self.config.ssl.port if ssl_is_valid else None
            serve_port = self.config.serve_port or 8000

            # Determine protocol: respect existing peer value, else derive from SSL
            http_protocol = peer.http_protocol or ("https" if ssl_is_valid else "http")

            # Determine port: respect existing peer value, else match the protocol
            if peer.http_port:
                http_port = peer.http_port
            elif http_protocol == "https" and ssl_port:
                http_port = ssl_port
            else:
                http_port = serve_port

            # Gather network info
            node_info = {
                "host": peer.host or self.config.peer_host or "",
                "port": peer.port or self.config.peer_port or 8003,
                "http_host": peer.http_host
                or (self.config.ssl.common_name if ssl_is_valid else None)
                or self.config.peer_host
                or "",
                "http_port": http_port,
                "http_protocol": http_protocol,
                "peer_type": peer.peer_type or PEER_TYPES.USER.value,
                "collateral_address": getattr(peer, "collateral_address", ""),
            }

            self.render(
                "node_announce.html",
                **{
                    "identity": identity,
                    "node_info": node_info,
                    "peer_type_seed": PEER_TYPES.SEED.value,
                    "peer_type_gateway": PEER_TYPES.SEED_GATEWAY.value,
                    "peer_type_provider": PEER_TYPES.SERVICE_PROVIDER.value,
                    "ssl_is_valid": ssl_is_valid,
                    "ssl_port": ssl_port,
                    "serve_port": serve_port,
                },
            )
        except Exception as e:
            self.app_log.error(f"Error in NodeAnnounceHandler.get: {e}")
            self.set_status(500)
            return self.render_as_json({"status": "error", "message": str(e)})

    async def post(self):
        """Process the node announcement and broadcast to the blockchain."""
        try:
            # Require authentication — either a valid JWT wallet token or the secure cookie
            if not await self.wallet_is_unlocked():
                self.set_status(401)
                return self.render_as_json(
                    {
                        "status": "error",
                        "message": "Authentication required. Please provide your node wallet WIF.",
                    }
                )

            # Validate that peer is configured
            if not hasattr(self.config, "peer") or not self.config.peer:
                self.set_status(400)
                return self.render_as_json(
                    {"status": "error", "message": "Node not configured."}
                )

            peer = self.config.peer
            if not peer.identity:
                self.set_status(400)
                return self.render_as_json(
                    {"status": "error", "message": "Node identity not configured."}
                )

            # Reject announcements before the dynamic-nodes fork
            current_height = self.config.LatestBlock.block.index
            if current_height < CHAIN.DYNAMIC_NODES_FORK:
                self.set_status(400)
                return self.render_as_json(
                    {
                        "status": "error",
                        "message": (
                            f"Node announcements are not active until block height "
                            f"{CHAIN.DYNAMIC_NODES_FORK}. Current height: {current_height}"
                        ),
                    }
                )

            # Parse form data
            data = json.loads(self.request.body) if self.request.body else {}

            # Validate required fields
            required_fields = ["host", "port", "http_host", "http_port"]
            for field in required_fields:
                if field not in data:
                    self.set_status(400)
                    return self.render_as_json(
                        {
                            "status": "error",
                            "message": f"Missing required field: {field}",
                        }
                    )

            # Build node announcement object.  Reference the on-chain identity
            # announcement (KEL inception) transaction id rather than embedding
            # the identity inline — the same format used for bootstrap nodes in
            # nodes.py.  Consumers resolve it to the authoritative anchor.
            kel_manager = getattr(self.config, "kel_manager", None)
            inception_txn_id = (
                getattr(kel_manager, "_inception_txn_id", None) if kel_manager else None
            )
            if not inception_txn_id:
                self.set_status(400)
                return self.render_as_json(
                    {
                        "status": "error",
                        "message": "Node has no on-chain identity announcement yet. "
                        "Wait for the KEL inception to be confirmed and try again.",
                    }
                )

            node_announcement = {
                "identity_announcement": inception_txn_id,
                "host": str(data.get("host", "")).strip(),
                "port": int(data.get("port", 8003)),
                "http_host": str(data.get("http_host", "")).strip(),
                "http_port": int(data.get("http_port", 8000)),
                "http_protocol": str(data.get("http_protocol", "https"))
                .strip()
                .lower(),
                "collateral_address": str(data.get("collateral_address", "")).strip(),
            }

            # Validate network values
            if not node_announcement["host"]:
                self.set_status(400)
                return self.render_as_json(
                    {"status": "error", "message": "Host cannot be empty"}
                )

            if ":" in node_announcement["host"]:
                self.set_status(400)
                return self.render_as_json(
                    {
                        "status": "error",
                        "message": "IPv6 addresses are not supported, please use an IPv4 address or hostname",
                    }
                )

            if ":" in node_announcement["http_host"]:
                self.set_status(400)
                return self.render_as_json(
                    {
                        "status": "error",
                        "message": "IPv6 addresses are not supported for HTTP host, please use an IPv4 address or hostname",
                    }
                )

            if node_announcement["port"] < 1 or node_announcement["port"] > 65535:
                self.set_status(400)
                return self.render_as_json(
                    {"status": "error", "message": "Port must be between 1 and 65535"}
                )

            if (
                node_announcement["http_port"] < 1
                or node_announcement["http_port"] > 65535
            ):
                self.set_status(400)
                return self.render_as_json(
                    {
                        "status": "error",
                        "message": "HTTP port must be between 1 and 65535",
                    }
                )

            if node_announcement["http_protocol"] not in ("http", "https"):
                self.set_status(400)
                return self.render_as_json(
                    {
                        "status": "error",
                        "message": "HTTP protocol must be 'http' or 'https'",
                    }
                )

            if not node_announcement["collateral_address"]:
                self.set_status(400)
                return self.render_as_json(
                    {
                        "status": "error",
                        "message": "collateral_address is required for node announcements",
                    }
                )

            if node_announcement["collateral_address"] == self.config.address:
                self.set_status(400)
                return self.render_as_json(
                    {
                        "status": "error",
                        "message": "collateral_address must be different from the node's wallet address",
                    }
                )

            # Create transaction with node announcement in relationship field
            node_announcement_str = NodeAnnouncement.from_dict(
                node_announcement
            ).to_string()
            relationship_hash = (
                hashlib.sha256(node_announcement_str.encode()).digest().hex()
            )
            is_v8 = current_height >= CHAIN.KEL_MULTI_ROTATION_FORK
            v8_batch = None
            if is_v8:
                from yadacoin.core import pqcrypto as _pqc
                from yadacoin.core.pqkeychain import pq_kel_key
                from yadacoin.core.pqv8 import build_pq_multi_rotation_txn
                from yadacoin.core.transactionutils import TU

                kel_manager = self.config.kel_manager
                latest, _tip_key, _tip_pub = await TU._resolve_kel_spend_tip(
                    self.config, kel_manager, onchain_only=True
                )
                if latest is None or getattr(latest, "version", None) != 8:
                    from bitcoin.wallet import P2PKHBitcoinAddress
                    from coincurve import PrivateKey as _CcPrivateKey

                    from yadacoin.core.keyrotation import derive_secure_path

                    next_key = derive_secure_path(
                        _tip_key["private_key"],
                        _tip_key["chain_code"],
                        kel_manager._second_factor,
                    )
                    two_key = derive_secure_path(
                        next_key["private_key"],
                        next_key["chain_code"],
                        kel_manager._second_factor,
                    )
                    next_pub = _CcPrivateKey(next_key["private_key"]).public_key.format(
                        compressed=True
                    )
                    two_pub = _CcPrivateKey(two_key["private_key"]).public_key.format(
                        compressed=True
                    )
                    built = await kel_manager.build_v8_kel_rotation(
                        secp_private_hex=next_key["private_key"].hex(),
                        secp_public_hex=next_pub.hex(),
                        secp_address=str(P2PKHBitcoinAddress.from_pubkey(next_pub)),
                        next_secp_private_hex=two_key["private_key"].hex(),
                        next_secp_public_hex=two_pub.hex(),
                        next_secp_address=str(P2PKHBitcoinAddress.from_pubkey(two_pub)),
                        prev_public_key_hash=latest.public_key_hash,
                        inception_public_key_hash=(
                            getattr(latest, "inception_public_key_hash", "")
                            or latest.public_key_hash
                        ),
                        rotation_index=int(latest.counter or 0) + 1,
                    )
                    txn = built["successor"]
                    txn.relationship = node_announcement_str
                    txn.relationship_hash = relationship_hash
                    txn.outputs = [
                        Output(
                            to=node_announcement["collateral_address"],
                            value=float(CHAIN.DYNAMIC_NODES_COLLATERAL_AMOUNT),
                        )
                    ]
                    try:
                        collateral = float(CHAIN.DYNAMIC_NODES_COLLATERAL_AMOUNT)
                        if collateral > 0 and not txn.inputs:
                            from yadacoin.core.transaction import Input

                            cursor = self.config.mongo.async_db.blocks.find(
                                {
                                    "transactions.outputs": {
                                        "$elemMatch": {
                                            "to": txn.public_key_hash,
                                            "value": {"$gte": collateral},
                                        }
                                    }
                                },
                                {"transactions": 1},
                                sort=[("index", -1)],
                            )
                            async for doc in cursor:
                                for raw in doc.get("transactions") or []:
                                    if not isinstance(raw, dict):
                                        continue
                                    if any(
                                        out.get("to") == txn.public_key_hash
                                        and float(out.get("value") or 0) >= collateral
                                        for out in raw.get("outputs", [])
                                    ):
                                        txn.inputs.append(
                                            Input(signature=raw.get("id"))
                                        )
                                        break
                                if txn.inputs:
                                    break
                        if not txn.inputs:
                            await txn.do_money()
                    except Exception as e:
                        self.app_log.error(f"Error gathering inputs: {e}")
                        self.set_status(400)
                        return self.render_as_json(
                            {
                                "status": "error",
                                "message": f"Insufficient funds: {str(e)}",
                            }
                        )
                    txn.hash = await txn.generate_hash()
                    txn.transaction_signature = _pqc.mldsa_sign(
                        txn.hash.encode("utf-8"), built["pq_keys"][0][0]
                    )
                    txn.rotations[1].signature = _pqc.mldsa_sign(
                        txn.hash.encode("utf-8"), built["pq_keys"][1][0]
                    )
                    package = [
                        built["transition"],
                        built["confirming"],
                        txn,
                    ]
                    v8_batch = package
                else:
                    tip_counter = int(latest.counter)
                    seed = kel_manager._pq_seed
                    second_factor = kel_manager._second_factor
                    start_index = tip_counter - 1
                    if pq_kel_key(seed, second_factor, start_index)[2] != (
                        latest.prerotated_key_hash
                    ):
                        self.set_status(500)
                        return self.render_as_json(
                            {
                                "status": "error",
                                "message": "PQ KEL tip does not match local seed.",
                            }
                        )
                    txn = await build_pq_multi_rotation_txn(
                        tip=latest,
                        seed_material=seed,
                        second_factor=second_factor,
                        outputs=[],
                        inputs=[],
                        rotations=2,
                        relationship=node_announcement_str,
                        txn_time=int(datetime.now(timezone.utc).timestamp()),
                        start_index=start_index,
                    )
                    package = [txn]
            else:
                txn = Transaction(
                    txn_time=int(datetime.now(timezone.utc).timestamp()),
                    public_key=peer.identity.public_key,
                    relationship=node_announcement_str,
                    relationship_hash=relationship_hash,
                    outputs=[
                        Output(
                            to=node_announcement["collateral_address"],
                            value=float(CHAIN.DYNAMIC_NODES_COLLATERAL_AMOUNT),
                        )
                    ],
                    inputs=[],
                    fee=0.0,
                    version=7,
                )

                # Gather inputs from wallet and return change to sender automatically
                try:
                    await txn.do_money()
                except Exception as e:
                    self.app_log.error(f"Error gathering inputs: {e}")
                    self.set_status(400)
                    return self.render_as_json(
                        {
                            "status": "error",
                            "message": f"Insufficient funds: {str(e)}",
                        }
                    )

                # Sign the transaction using the node's private key
                try:
                    txn.hash = await txn.generate_hash()
                    (
                        _pub,
                        txn.transaction_signature,
                    ) = await self.config.kel_manager.generate_signature(txn.hash)
                    txn.public_key = _pub
                except Exception as e:
                    self.app_log.error(f"Error signing transaction: {e}")
                    self.set_status(500)
                    return self.render_as_json(
                        {
                            "status": "error",
                            "message": f"Failed to sign announcement: {str(e)}",
                        }
                    )
                package = [txn]

            # Verify the transaction before inserting into the mempool
            from yadacoin.core.keyeventlog import (
                DoesNotSpendEntirelyToPrerotatedKeyHashException,
                KELException,
            )

            try:
                await txn.verify(
                    check_input_spent=True,
                    check_max_inputs=current_height > CHAIN.CHECK_MAX_INPUTS_FORK,
                    check_masternode_fee=current_height
                    >= CHAIN.CHECK_MASTERNODE_FEE_FORK,
                    check_kel=current_height >= CHAIN.CHECK_KEL_FORK,
                    check_dynamic_nodes=current_height >= CHAIN.DYNAMIC_NODES_FORK,
                    mempool=True,
                    batch_txns=v8_batch,
                )
            except InvalidTransactionException as e:
                self.app_log.error(f"Transaction verification failed: {e}")
                self.set_status(400)
                return self.render_as_json(
                    {"status": "error", "message": f"Invalid transaction: {str(e)}"}
                )
            except InvalidTransactionSignatureException as e:
                self.app_log.error(f"Transaction signature invalid: {e}")
                self.set_status(400)
                return self.render_as_json(
                    {
                        "status": "error",
                        "message": f"Invalid transaction signature: {str(e)}",
                    }
                )
            except (
                DoesNotSpendEntirelyToPrerotatedKeyHashException,
                KELException,
            ) as e:
                self.app_log.error(f"KEL verification failed: {e}")
                self.set_status(400)
                return self.render_as_json(
                    {"status": "error", "message": f"Key event log error: {str(e)}"}
                )
            except MissingInputTransactionException:
                # Inputs not yet confirmed — still insert so the mempool can retry
                pass
            except Exception as e:
                self.app_log.error(f"Unexpected verification error: {e}")
                self.set_status(500)
                return self.render_as_json(
                    {"status": "error", "message": f"Verification error: {str(e)}"}
                )

            # Insert into local miner_transactions collection for broadcasting
            # (The node will pick it up and broadcast to peers)
            try:
                for item in package:
                    await self.config.mongo.async_db.miner_transactions.replace_one(
                        {"id": item.transaction_signature},
                        item.to_dict(),
                        upsert=True,
                    )
            except Exception as e:
                self.app_log.error(f"Error inserting transaction: {e}")
                self.set_status(500)
                return self.render_as_json(
                    {
                        "status": "error",
                        "message": f"Failed to broadcast announcement: {str(e)}",
                    }
                )

            # Broadcast to peers
            if "node" in self.config.modes:
                try:
                    payload = (
                        {"transactions": [item.to_dict() for item in package]}
                        if len(package) > 1
                        else {"transaction": txn.to_dict()}
                    )
                    async for peer_stream in self.config.peer.get_sync_peers():
                        await self.config.nodeShared.write_params(
                            peer_stream, "newtxn", payload
                        )
                        if peer_stream.peer.protocol_version > 1:
                            self.config.nodeClient.retry_messages[
                                (
                                    peer_stream.peer.rid,
                                    "newtxn",
                                    txn.transaction_signature,
                                )
                            ] = {"transaction": txn.to_dict()}
                except Exception as e:
                    self.app_log.warning(
                        f"Error broadcasting to peers (transaction still in mempool): {e}"
                    )

            return self.render_as_json(
                {
                    "status": "success",
                    "message": f"Node announcement broadcast successfully. Collateral of {CHAIN.DYNAMIC_NODES_COLLATERAL_AMOUNT} YDA sent to {node_announcement['collateral_address']}",
                    "transaction_signature": txn.transaction_signature,
                    "collateral_amount": CHAIN.DYNAMIC_NODES_COLLATERAL_AMOUNT,
                    "collateral_address": node_announcement["collateral_address"],
                    "timestamp": int(datetime.now(timezone.utc).timestamp()),
                }
            )

        except Exception as e:
            self.app_log.error(f"Error in NodeAnnounceHandler.post: {e}")
            self.set_status(500)
            return self.render_as_json({"status": "error", "message": str(e)})


@jwtauthwallet
class NodeAnnounceTestHandler(BaseHandler):
    """Return expected config values so the form can verify its entries match."""

    async def get(self):
        try:
            if not hasattr(self.config, "peer") or not self.config.peer:
                self.set_status(400)
                return self.render_as_json(
                    {"status": "error", "message": "Node not configured."}
                )

            peer = self.config.peer
            ssl_is_valid = hasattr(self.config, "ssl") and bool(
                self.config.ssl.is_valid()
            )
            ssl_port = self.config.ssl.port if ssl_is_valid else None
            serve_port = self.config.serve_port or 8000
            expected_protocol = "https" if ssl_is_valid else "http"

            return self.render_as_json(
                {
                    "status": "ok",
                    "ssl_is_valid": ssl_is_valid,
                    "expected": {
                        "host": peer.host or self.config.peer_host or "",
                        "port": peer.port or self.config.peer_port or 8003,
                        "http_host": (
                            self.config.ssl.common_name if ssl_is_valid else None
                        )
                        or self.config.peer_host
                        or "",
                        "http_port_https": ssl_port,
                        "http_port_http": serve_port,
                        "http_protocol": expected_protocol,
                    },
                }
            )
        except Exception as e:
            self.app_log.error(f"Error in NodeAnnounceTestHandler.get: {e}")
            self.set_status(500)
            return self.render_as_json({"status": "error", "message": str(e)})


class NodeAnnounceUnlockedHandler(BaseHandler):
    async def get(self):
        self.render_as_json({"unlocked": await self.wallet_is_unlocked()})


class NodeAnnounceUnlockHandler(BaseHandler):
    """Issue the operator cookie/JWT used by /node-announce.

    The page has always posted here, but the handler was missing.  Accept the
    node's configured private key or WIF only, then issue the standard operator
    session cookie and return a truthy token for the page's localStorage.
    """

    async def post(self):
        try:
            body = json.loads(self.request.body or "{}")
        except ValueError:
            self.set_status(400)
            return self.render_as_json(
                {"status": "error", "message": "invalid json body"}
            )
        supplied = str(body.get("key_or_wif") or "").strip()
        candidates = []
        for attr in ("private_key", "wif"):
            value = getattr(self.config, attr, None)
            if isinstance(value, bytes):
                value = value.hex()
            if value:
                candidates.append(str(value).strip())
        if not supplied or not candidates:
            self.set_status(401)
            return self.render_as_json(
                {"status": "error", "message": "Authentication failed."}
            )
        if not any(hmac.compare_digest(supplied, item) for item in candidates):
            self.set_status(401)
            return self.render_as_json(
                {"status": "error", "message": "Authentication failed."}
            )
        token = await self.issue_operator_session()
        self.render_as_json(
            {
                "status": "success",
                "token": token or "cookie",
                "expires": 23040,
            }
        )


NODE_ANNOUNCE_HANDLERS = [
    (r"/node-announce", NodeAnnounceHandler),
    (r"/node-announce/test", NodeAnnounceTestHandler),
    (r"/unlocked", NodeAnnounceUnlockedHandler),
    (r"/unlock", NodeAnnounceUnlockHandler),
]
