"""Unit tests for the Cheat Engine .CT parser/renderer."""

import pytest

from cheatstudio.errors import CheatStudioError
from cheatstudio.table import ce_table

SAMPLE = """<?xml version="1.0" encoding="utf-8"?>
<CheatTable CheatEngineVersion="7.4">
  <CheatEntries>
    <CheatEntry>
      <ID>0</ID>
      <Description>"Player Health"</Description>
      <VariableType>4 Bytes</VariableType>
      <Address>game.exe+1234</Address>
    </CheatEntry>
    <CheatEntry>
      <ID>1</ID>
      <Description>"Mana via pointer"</Description>
      <VariableType>Float</VariableType>
      <Address>game.exe+501000</Address>
      <Offsets>
        <Offset>4C0</Offset>
        <Offset>18</Offset>
      </Offsets>
    </CheatEntry>
    <CheatEntry>
      <ID>2</ID>
      <Description>"Group with children"</Description>
      <VariableType>Group</VariableType>
      <CheatEntries>
        <CheatEntry>
          <ID>3</ID>
          <Description>"Byte inside group"</Description>
          <VariableType>Byte</VariableType>
          <Address>1AF</Address>
        </CheatEntry>
        <CheatEntry>
          <ID>4</ID>
          <Description>"Unsupported thing"</Description>
          <VariableType>Binary</VariableType>
          <Address>2AF</Address>
        </CheatEntry>
      </CheatEntries>
    </CheatEntry>
  </CheatEntries>
</CheatTable>
"""


def test_parse_types_addresses_and_quotes():
    entries, warnings = ce_table.parse_ce_table(SAMPLE)
    # the only warning is the deliberately unsupported Binary entry inside the group
    assert warnings == [
        "entry 'Unsupported thing': VariableType 'Binary' is not supported, skipped"
    ]
    assert len(entries) == 3

    health, mana, byte_entry = entries
    assert health["description"] == "Player Health"  # quotes stripped
    assert health["address_expr"] == "game.exe+0x1234"  # CE hex offset normalized
    assert health["type_name"] == "int32"
    assert health["offsets"] == []

    assert mana["type_name"] == "float"
    assert mana["address_expr"] == "game.exe+0x501000"
    # CE lists offsets innermost-first: [4C0, 18] in the XML -> natural [0x18, 0x4C0]
    assert mana["offsets"] == [0x18, 0x4C0]

    assert byte_entry["type_name"] == "uint8"
    assert byte_entry["address_expr"] == "0x1AF"  # bare CE hex gets a 0x prefix


def test_parse_unsupported_type_is_skipped_with_warning():
    xml = SAMPLE.replace('4 Bytes', '2 Bytes')  # keep types known, add one bad entry
    xml = xml.replace(
        "</CheatEntries>\n</CheatTable>",
        """  <CheatEntry>
          <ID>9</ID>
          <Description>"Weird"</Description>
          <VariableType>CodePage</VariableType>
          <Address>0x40</Address>
        </CheatEntry>
      </CheatEntries>
    </CheatTable>""",
    )
    entries, warnings = ce_table.parse_ce_table(xml)
    assert any("CodePage" in warning for warning in warnings)
    assert all(entry["description"] != "Weird" for entry in entries)


def test_parse_type_mapping_table():
    rows = [
        ('a', 'Byte', '0x1'),
        ('b', '2 Bytes', '0x2'),
        ('c', '8 Bytes', '0x3'),
        ('d', 'Double', '0x4'),
        ('e', 'String', '0x5'),
        ('f', 'Array of byte', '0x6'),
    ]
    body = "\n".join(
        f'<CheatEntry><Description>"{name}"</Description>'
        f"<VariableType>{vtype}</VariableType><Address>{address}</Address></CheatEntry>"
        for name, vtype, address in rows
    )
    xml = f"<CheatTable><CheatEntries>{body}</CheatEntries></CheatTable>"
    entries, _warnings = ce_table.parse_ce_table(xml)
    assert [entry["type_name"] for entry in entries] == [
        "uint8",
        "int16",
        "int64",
        "double",
        "string",
        "bytes",
    ]


def test_parse_bad_offset_and_missing_address_warn():
    xml = (
        "<CheatTable><CheatEntries>"
        '<CheatEntry><Description>"bad offset"</Description><VariableType>Float</VariableType>'
        "<Address>0x1</Address><Offsets><Offset>zz</Offset></Offsets></CheatEntry>"
        '<CheatEntry><Description>"no address"</Description>'
        "<VariableType>Float</VariableType></CheatEntry>"
        "</CheatEntries></CheatTable>"
    )
    entries, warnings = ce_table.parse_ce_table(xml)
    assert entries == []
    assert len(warnings) == 2


def test_parse_invalid_xml_raises():
    with pytest.raises(CheatStudioError):
        ce_table.parse_ce_table("<CheatTable><CheatEntries>")
    with pytest.raises(CheatStudioError):
        ce_table.parse_ce_table("<NotATable/>")


def test_ce_address_normalization():
    assert ce_table._ce_address_to_expr("game.exe+1234") == "game.exe+0x1234"
    assert ce_table._ce_address_to_expr("game.exe+0xAB") == "game.exe+0xAB"
    assert ce_table._ce_address_to_expr("1AF") == "0x1AF"
    assert ce_table._ce_address_to_expr("0x1AF") == "0x1AF"
    assert ce_table._ce_address_to_expr("base+7fff*2") == "base+7fff*2"  # not address-shaped


def test_render_roundtrip():
    entries, _warnings = ce_table.parse_ce_table(SAMPLE)
    for entry in entries:
        entry["row_id"] = 0
    rendered = ce_table.render_ce_table(entries)
    reparsed, warnings = ce_table.parse_ce_table(rendered)
    assert warnings == []
    assert len(reparsed) == 3
    original = {entry["description"]: entry for entry in entries}
    for entry in reparsed:
        source = original[entry["description"]]
        assert entry["type_name"] == source["type_name"]
        assert entry["address_expr"] == source["address_expr"]
        assert entry["offsets"] == source["offsets"]
    # the exported XML uses CE's own unprefixed-hex style again
    assert "<Address>game.exe+1234</Address>" in rendered
    assert "<Offset>18</Offset>" in rendered and "<Offset>4C0</Offset>" in rendered
