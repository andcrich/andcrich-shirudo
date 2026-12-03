-- SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

-- The TLS groups OpenSSL 3.5 knows, by their IANA number.
local groups = {
	[0x0017] = "secp256r1",
	[0x0018] = "secp384r1",
	[0x0019] = "secp521r1",
	[0x001d] = "x25519",
	[0x001e] = "x448",
	[0x0100] = "ffdhe2048",
	[0x0101] = "ffdhe3072",
	[0x0102] = "ffdhe4096",
	[0x0103] = "ffdhe6144",
	[0x0104] = "ffdhe8192",
	[0x0200] = "MLKEM512",
	[0x0201] = "MLKEM768",
	[0x0202] = "MLKEM1024",
	[0x11eb] = "SecP256r1MLKEM768",
	[0x11ec] = "X25519MLKEM768",
	[0x11ed] = "SecP384r1MLKEM1024",
	[0x10000] = "TLS 1.2 or older",
}

-- struct kex_key: a little-endian __u32, then the task name up to its NUL.
local function key_id(hex)
	return tonumber(string.sub(hex, 7, 8) .. string.sub(hex, 5, 6) ..
		string.sub(hex, 3, 4) .. string.sub(hex, 1, 2), 16)
end

local function key_server(hex)
	local name = {}
	for i = 9, #hex - 1, 2 do
		local byte = tonumber(string.sub(hex, i, i + 1), 16)
		if byte == 0 then
			break
		end
		name[#name + 1] = string.char(byte)
	end
	return table.concat(name)
end

local function point(input, row, verdict, value)
	return {
		startTimeUnixNano = input.startTimeUnixNano,
		timeUnixNano = input.timeUnixNano,
		asInt = value,
		attributes = {
			{key = "server", value = {stringValue = row.server}},
			{key = "key_exchange", value = {stringValue =
				groups[row.id] or string.format("0x%04x", row.id)}},
			{key = "verdict", value = {stringValue = verdict}},
		},
	}
end

function decode(input)
	local data = input.data
	local stride = math.ceil((data.value_size or 16) / 8) * 8
	local cpus = data.n_cpus or 1
	local rows = {}
	for _, entry in ipairs(data.entries or {}) do
		local passed, blocked = "0", "0"
		for cpu = 0, cpus - 1 do
			local base = cpu * stride
			passed = shirudo.u64_add(passed,
				shirudo.hex_u64(entry.value_hex, base))
			blocked = shirudo.u64_add(blocked,
				shirudo.hex_u64(entry.value_hex, base + 8))
		end
		rows[#rows + 1] = {server = key_server(entry.key_hex),
			id = key_id(entry.key_hex), passed = passed,
			blocked = blocked}
	end
	table.sort(rows, function(a, b)
		if a.server ~= b.server then
			return a.server < b.server
		end
		return a.id < b.id
	end)

	local points = {}
	for _, row in ipairs(rows) do
		if row.passed ~= "0" then
			points[#points + 1] = point(input, row, "passed",
				row.passed)
		end
		if row.blocked ~= "0" then
			points[#points + 1] = point(input, row, "blocked",
				row.blocked)
		end
	end
	return {
		{name = "tls_pqc_kex.handshakes", unit = "1",
			description = "TLS handshakes by key exchange and verdict",
			sum = {
				aggregationTemporality = 2,
				isMonotonic = true,
				dataPoints = points,
			}},
	}
end
