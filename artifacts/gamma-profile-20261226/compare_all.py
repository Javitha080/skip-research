import json, pathlib, re, struct, sys, uuid

sys.path.insert(0, r'OffsetFinder2-main\OffsetFinder2-main')
import terminus_profile as tp

KC = pathlib.Path(r'lab\pulled\kernelcache.24B156.bin')
ROW = pathlib.Path(r'artifacts\gamma-profile-20261226\row.stdout')
LARA = pathlib.Path(r'artifacts\gamma-profile-20261226\lara-iphone13,2-24b156.raw.json')

blob = KC.read_bytes()
# kernel LC_UUID
k = tp.images(blob)['com.apple.kernel']
for cursor, cmd, size in tp.load_commands(blob, k.fileoff):
    if cmd == 0x1B:  # LC_UUID
        raw = blob[cursor + 8:cursor + 24]
        print('kernel LC_UUID:', str(uuid.UUID(bytes=raw)).upper(), raw.hex())
        break

# parse fields out of generated row
text = ROW.read_text()
# resolve multi-line capability expression to its mask
caps_m = re.search(r'\.capabilities = ([\s\S]*?),\n', text)
cap_names = ['BootKCRead', 'BootKCWrite', 'UnalignedBufferIO', 'ExactRelayRestore',
             'TransientZeroWrite', 'ArbitraryMappedRead', 'ArbitraryMappedWrite',
             'CrossQwordIO', 'CrossPageIO', 'NeighborPreserving', 'NoTargetZero',
             'PersistentLifecycle']
cap_mask = 0
for i, n in enumerate(cap_names):
    if 'KRWCapability' + n in caps_m.group(1):
        cap_mask |= 1 << i
fields = {}
for m in re.finditer(r'\.(\w+) = ([^,\n]+),', text):
    fields[m.group(1)] = m.group(2).strip()
for k2 in list(fields):
    v = fields[k2]
    if v.endswith('ULL'):
        fields[k2] = int(v[:-3], 0)
    elif v.startswith('0x'):
        try:
            fields[k2] = int(v, 0)
        except ValueError:
            pass
    elif re.fullmatch(r'\d+', v):
        fields[k2] = int(v)
    elif v.startswith('"'):
        fields[k2] = v.strip('"')
fields['capabilities'] = cap_mask

lara = json.loads(LARA.read_text())
p = lara['profile']
ex = p['extra_db_offsets']
mapping = [
    ('static_kernel_base', 'staticKernelBase'),
    ('image_size', 'imageSize'),
    ('text_exec_base', 'textExecBase'),
    ('text_exec_probe_size', 'textExecProbeSize'),
    ('trace_ring_base', 'traceRingBase'),
    ('trace_ring_counter', 'traceRingCounter'),
    ('scratch_base', 'scratchBase'),
    ('scratch_size', 'scratchSize'),
    ('host_vm_info64_control_base', 'hostVMInfo64ControlBase'),
    ('host_vm_info64_data_base', 'hostVMInfo64DataBase'),
    ('host_vm_info64_size', 'hostVMInfo64Size'),
    ('bulk_read_control_base', 'bulkReadControlBase'),
    ('bulk_read_data_base', 'bulkReadDataBase'),
    ('bulk_read_ack_control_base', 'bulkReadAckControlBase'),
    ('bulk_read_ack_data_base', 'bulkReadAckDataBase'),
    ('read_post_object_link_offset', 'readPostObjectLinkOffset'),
    ('read_sink_low_plane', 'readSinkLowPlane'),
    ('read_sink_high_plane', 'readSinkHighPlane'),
    ('write_low_plane', 'writeLowPlane'),
    ('write_high_plane', 'writeHighPlane'),
    ('hwx_cpusubtype', 'hwxCPUSubtype'),
    ('capabilities', 'capabilities'),
    ('exact_bind_vector_offset', 'exactBindVectorOffset'),
    ('read_template', 'readTemplate'),
    ('read_template_size', 'readTemplateSize'),
    ('read_template_sha256', 'readTemplateSHA256'),
    ('write_template', 'writeTemplate'),
    ('write_template_size', 'writeTemplateSize'),
    ('write_template_sha256', 'writeTemplateSHA256'),
    ('exact_write_template', 'exactWriteTemplate'),
    ('exact_write_template_size', 'exactWriteTemplateSize'),
    ('exact_write_template_sha256', 'exactWriteTemplateSHA256'),
    ('zero_template', 'zeroTemplate'),
    ('zero_template_size', 'zeroTemplateSize'),
    ('zero_template_sha256', 'zeroTemplateSHA256'),
    ('zero_map_count', 'zeroMapCount'),
]
match = diff = 0
print('\n%-34s %-22s %-22s %s' % ('field', 'OffsetFinder2', 'lara extra_db', 'cmp'))
for lk, rk in mapping:
    lv, rv = ex.get(lk), fields.get(rk)
    same = lv == rv
    match += same
    diff += (not same)
    fmt = lambda x: (hex(x) if isinstance(x, int) and x > 255 else str(x))
    print('%-34s %-22s %-22s %s' % (lk, fmt(rv), fmt(lv), 'MATCH' if same else 'DIFF'))
print(f'\nmatched {match}/{match + diff}; diffs {diff}')
print('lara kernel_sha256:', p.get('kernel_sha256'))
print('lara kernel_uuid  :', p.get('kernel_uuid'))
print('lara envelope inner sha256:', lara.get('sha256'))
print('lara profile generated_at:', p.get('generated_at'), 'generated_from:', p.get('generated_from'))
