local mycel_proto = Proto("mycel", "Mycel Post-Quantum Mesh Application Frame")

local f_src_port = ProtoField.uint32("mycel.src_port", "Source App Port", base.DEC)
local f_dst_port = ProtoField.uint32("mycel.dst_port", "Destination App Port", base.DEC)
local f_payload_len = ProtoField.uint32("mycel.payload_len", "Payload Length", base.DEC)
local f_payload = ProtoField.bytes("mycel.payload", "Application Payload")
local f_payload_text = ProtoField.string("mycel.payload_text", "Payload (UTF-8)")

mycel_proto.fields = {
	f_src_port,
	f_dst_port,
	f_payload_len,
	f_payload,
	f_payload_text
}

function mycel_proto.dissector(buffer, pinfo, tree)
	local total_len = buffer:len()
	if total_len < 8 then
		return
	end

	pinfo.cols.protocol = "MYCEL"

	local src_port = buffer(0, 4):uint()
	local dst_port = buffer(4, 4):uint()
	local payload_len = total_len - 8

	pinfo.cols.info = string.format("App %u -> %u Len=%u", src_port, dst_port, payload_len)

	local subtree = tree:add(mycel_proto, buffer(), "Mycel Application Frame")
	subtree:add(f_src_port, buffer(0, 4))
	subtree:add(f_dst_port, buffer(4, 4))
	subtree:add(f_payload_len, payload_len):set_generated()

	if payload_len > 0 then
		local payload_tvb = buffer(8, payload_len)
		subtree:add(f_payload, payload_tvb)
		subtree:add(f_payload_text, payload_tvb)
	end
end

local eth_table = DissectorTable.get("ethertype")
eth_table:add(0x88B5, mycel_proto)