-- SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

function decode(input)
	local data = input.data
	local entry = data.entries and data.entries[1]
	if not entry then
		error("missing user namespace unshare counter entry")
	end
	local stride = math.ceil((data.value_size or 8) / 8) * 8
	local cpus = data.n_cpus or 1
	local calls = "0"
	for cpu = 0, cpus - 1 do
		calls = shirudo.u64_add(calls,
			shirudo.hex_u64(entry.value_hex, cpu * stride))
	end
	return {
		{
			name = "kernel_obs.userns_unshare_calls",
			unit = "1",
			description = "unshare calls requesting a new user namespace",
			sum = {
				aggregationTemporality = 2,
				isMonotonic = true,
				dataPoints = {
					{
						startTimeUnixNano = input.startTimeUnixNano,
						timeUnixNano = input.timeUnixNano,
						asInt = calls,
					},
				},
			},
		},
	}
end
