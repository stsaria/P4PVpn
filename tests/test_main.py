import json
import sys
from types import SimpleNamespace

import pytest

from P4PCore.common.model.Signer import Signer
from P4PCore.common.model.NodeIdentify import NodeIdentify

from P4PVpn.__main__ import (
    _applyConfig,
    amain,
    _loadNodes,
    _loadOrGeneratePrivateKey,
    _saveNodes,
    _ensureConfigFile,
    _nodeIdentifyToId,
    _workerTunName,
    createArgumentParser,
    main,
)


@pytest.mark.asyncio
async def testAutomaticListenPortIsResolvedBeforeRunnerCreation(monkeypatch):
    args = SimpleNamespace(
        configFile=None,
        listenHostV4="127.0.0.1",
        listenHostV6="::1",
        listenPort=0,
        nodeStateIntervalSeconds=0,
    )
    monkeypatch.setattr(
        "P4PVpn.__main__.findFreeUdpPort",
        lambda hostV4, hostV6: 12345,
    )
    monkeypatch.setattr(
        "P4PVpn.__main__._ensureConfigFile",
        lambda path: None,
    )
    monkeypatch.setattr(
        "P4PVpn.__main__._applyConfig",
        lambda value: value,
    )

    with pytest.raises(ValueError, match="nodeStateIntervalSeconds > 0"):
        await amain(args)

    assert args.listenPort == 12345


def testArgumentParserAcceptsMultipleBootstrapNodesAndPublicKeys():
    firstNode = NodeIdentify(
        ip="::1",
        port=4000,
        publicKey=Signer(b"\x11" * 32).publicKey,
    )
    secondNode = NodeIdentify(
        ip="127.0.0.1",
        port=5000,
        publicKey=Signer(b"\x12" * 32).publicKey,
    )
    args = createArgumentParser().parse_args([
        "--bootstrapNode",
        _nodeIdentifyToId(firstNode),
        "--bootstrapNode",
        _nodeIdentifyToId(secondNode),
        "--peerPublicKey",
        Signer(b"\x22" * 32).publicKey.publicKeyBytes.hex(),
    ])

    assert args.bootstrapNode == [("::1", 4000), ("127.0.0.1", 5000)]
    assert args.peerPublicKey[0].publicKeyBytes == Signer(b"\x22" * 32).publicKey.publicKeyBytes


def testManagementArgumentAliasesAreAvailable():
    args = createArgumentParser().parse_args([
        "-g",
        "-b",
        "127.0.0.1:4000",
        "-n",
        "base64-node-id",
        "-p",
        "22" * 1952,
    ])

    assert args.getPublicKey
    assert args.addBootstrapNode == ["127.0.0.1:4000"]
    assert args.addNode == ["base64-node-id"]
    assert args.addPeerPublicKey == ["22" * 1952]


def testGetPublicKeyManagementOptionDoesNotStartVpn(tmp_path, monkeypatch, capsys):
    privateKeyPath = tmp_path / "private-key"
    configPath = tmp_path / "config.json"
    configPath.write_text(
        json.dumps({"privateKeyFile": str(privateKeyPath)}),
        encoding="utf-8",
    )
    monkeypatch.setattr(sys, "argv", [
        "P4PVpn",
        "--configFile",
        str(configPath),
        "--getPublicKey",
    ])

    main()

    assert capsys.readouterr().out.strip() == (
        _loadOrGeneratePrivateKey(privateKeyPath).publicKey.publicKeyBytes.hex()
    )


@pytest.mark.parametrize("value", ("127.0.0.1", "not-base64", ""))
def testArgumentParserRejectsInvalidBootstrapNode(value:str):
    with pytest.raises(SystemExit):
        createArgumentParser().parse_args(["--bootstrapNode", value])


def testArgumentParserAcceptsPrivateKey():
    args = createArgumentParser().parse_args(["--privateKey", "22" * 32])

    assert args.privateKey.publicKey.publicKeyBytes


@pytest.mark.parametrize("value", (None, ""))
def testEmptyConfiguredPrivateKeyUsesGeneratedSeed(tmp_path, value):
    configPath = tmp_path / "config.json"
    privateKeyPath = tmp_path / "private-key"
    configPath.write_text(
        json.dumps({
            "privateKey": value,
            "privateKeyFile": str(privateKeyPath),
        }),
        encoding="utf-8",
    )
    args = createArgumentParser().parse_args(["--configFile", str(configPath)])

    args = _applyConfig(args)
    assert args.privateKey is None
    assert _loadOrGeneratePrivateKey(args.privateKeyFile).publicKey.publicKeyBytes
    assert privateKeyPath.exists()


def testArgumentParserAcceptsTunName():
    args = createArgumentParser().parse_args(["--tunName", "p4p0"])

    assert args.tunName == "p4p0"


def testWorkerTunNamesAreUniqueAndFitLinuxInterfaceLimit():
    firstName = _workerTunName("tun0", parentPid=0x1234, workerIndex=1)
    secondName = _workerTunName("tun0", parentPid=0x1234, workerIndex=2)
    longName = _workerTunName("a-very-long-interface-name", parentPid=0x1234, workerIndex=3)

    assert firstName != secondName
    assert len(firstName) <= 15
    assert len(secondName) <= 15
    assert len(longName) <= 15


def testConfigPeerNodesContainOnlyPublicKeys(tmp_path):
    configPath = tmp_path / "config.json"
    configPath.write_text(
        '{"vpnPeerNodes": ["' + Signer(b"\x33" * 32).publicKey.publicKeyBytes.hex() + '"]}',
        encoding="utf-8",
    )
    args = createArgumentParser().parse_args(["--configFile", str(configPath)])

    args = _applyConfig(args)

    assert [key.publicKeyBytes for key in args.peerPublicKey] == [
        Signer(b"\x33" * 32).publicKey.publicKeyBytes
    ]


def testConfigBootstrapNodesAreValidated(tmp_path):
    nodeId = _nodeIdentifyToId(NodeIdentify(
        ip="127.0.0.1",
        port=4000,
        publicKey=Signer(b"\x21" * 32).publicKey,
    ))
    configPath = tmp_path / "config.json"
    configPath.write_text(
        json.dumps({"bootstrapNodes": [nodeId]}),
        encoding="utf-8",
    )
    args = createArgumentParser().parse_args(["--configFile", str(configPath)])

    assert _applyConfig(args).bootstrapNodes == [("127.0.0.1", 4000)]

    configPath.write_text(
        json.dumps({"bootstrapNodes": ["not-base64"]}),
        encoding="utf-8",
    )
    args = createArgumentParser().parse_args(["--configFile", str(configPath)])

    with pytest.raises(ValueError, match="Invalid bootstrap node"):
        _applyConfig(args)


@pytest.mark.asyncio
async def testConfiguredNodeStateIntervalMustBePositive(tmp_path):
    privateKeyPath = tmp_path / "private-key"
    configPath = tmp_path / "config.json"
    configPath.write_text(
        json.dumps({
            "nodeStateIntervalSeconds": 0,
            "privateKeyFile": str(privateKeyPath),
        }),
        encoding="utf-8",
    )
    args = createArgumentParser().parse_args(["--configFile", str(configPath)])

    with pytest.raises(ValueError, match="nodeStateIntervalSeconds > 0"):
        await amain(args)

    assert not privateKeyPath.exists()


def testPrivateKeyIsGeneratedAndReused(tmp_path):
    path = tmp_path / "private-key"

    firstSigner = _loadOrGeneratePrivateKey(path)
    secondSigner = _loadOrGeneratePrivateKey(path)

    assert firstSigner.publicKey == secondSigner.publicKey
    assert len(path.read_text(encoding="ascii").strip()) == 64
    assert path.stat().st_mode & 0o777 == 0o600


def testConfigFileIsGeneratedOnlyWhenMissing(tmp_path):
    path = tmp_path / "config.json"

    _ensureConfigFile(path)
    firstContent = path.read_text(encoding="utf-8")
    _ensureConfigFile(path)

    assert path.read_text(encoding="utf-8") == firstContent
    assert '"privateKeyFile": "p4pvpn-private-key"' in firstContent
    assert path.stat().st_mode & 0o777 == 0o600


def testNodeStateIsAutomaticallyCreatedAndRoundTrips(tmp_path):
    node = NodeIdentify(
        ip="127.0.0.1",
        port=4000,
        publicKey=Signer(bytes(32)).publicKey,
    )
    path = tmp_path / "nodes"

    assert not path.exists()
    assert _loadNodes(path) == set()

    _saveNodes(path, {node})

    assert _loadNodes(path) == {node}


def testInvalidNodeStateIsRejectedClearly(tmp_path):
    path = tmp_path / "nodes"
    path.write_text(
        "not-base64\n",
        encoding="ascii",
    )

    with pytest.raises(ValueError, match="Node ID must be valid Base64"):
        _loadNodes(path)
