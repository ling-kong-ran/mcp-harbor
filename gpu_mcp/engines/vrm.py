"""Atomic VRM 0.x / 1.0 GLB license metadata updater."""
import json
import os
import pathlib
import struct
import uuid

PRESETS = ('commercial_modifiable', 'restrictive')


def _apply_license_metadata(doc, preset):
    if preset not in PRESETS:
        raise ValueError(f'Unsupported VRM license preset: {preset}')
    exts = doc.get('extensions', {})
    if ('VRMC_vrm' in exts) == ('VRM' in exts):
        raise ValueError('Model must contain unambiguous VRM 1.0 or VRM 0.x metadata.')
    commercial = preset == 'commercial_modifiable'
    if 'VRMC_vrm' in exts:
        meta = exts['VRMC_vrm'].get('meta')
        if not isinstance(meta, dict):
            raise ValueError('VRM 1.0 meta object is missing.')
        meta.update(
            avatarPermission='everyone' if commercial else 'onlyAuthor',
            commercialUsage='corporation' if commercial else 'personalNonProfit',
            modification='allowModificationRedistribution' if commercial else 'prohibited',
            allowRedistribution=commercial,
            creditNotation='required',
        )
        ver = '1.0'
    else:
        meta = exts['VRM'].get('meta')
        if not isinstance(meta, dict):
            raise ValueError('VRM 0.x meta object is missing.')
        meta.update(
            allowedUserName='Everyone' if commercial else 'OnlyAuthor',
            commercialUssageName='Allow' if commercial else 'Disallow',
            licenseName='CC_BY' if commercial else 'Redistribution_Prohibited',
            otherLicenseUrl='',
        )
        ver = '0.0'
    return {
        'format': ver,
        'license_preset': preset,
        'license': {
            'commercial_use': commercial,
            'modification': commercial,
            'redistribution': commercial,
            'credit_required': True,
        },
    }


def set_vrm_license(file_path, preset='commercial_modifiable'):
    fp = pathlib.Path(file_path)
    tmp = fp.with_name('.vrm-lic-' + uuid.uuid4().hex[:10] + '.tmp')
    try:
        with fp.open('rb') as src:
            size = os.fstat(src.fileno()).st_size
            hdr = src.read(20)
            if len(hdr) != 20:
                raise ValueError('VRM container is incomplete.')
            magic, version, total, length, kind = struct.unpack('<4sIIII', hdr)
            if magic != b'glTF' or version != 2 or total != size or kind != 0x4E4F534A or not (0 < length <= 16 * 1024 ** 2) or length % 4 or 20 + length > total:
                raise ValueError('Invalid VRM/GLB container header.')
            doc = json.loads(src.read(length))
            receipt = _apply_license_metadata(doc, preset)
            encoded = json.dumps(doc, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
            encoded += b' ' * (-len(encoded) % 4)
            final_size = total - length + len(encoded)
            if final_size > 0xFFFFFFFF:
                raise ValueError('VRM exceeds 4 GiB GLB limit.')
            with tmp.open('xb') as out:
                out.write(struct.pack('<4sIIII', b'glTF', 2, final_size, len(encoded), kind))
                out.write(encoded)
                rem = total - 20 - length
                while rem:
                    chdr = src.read(8)
                    if len(chdr) != 8:
                        raise ValueError('Incomplete VRM chunk.')
                    csize, ckind = struct.unpack('<II', chdr)
                    if csize % 4 or csize + 8 > rem or ckind == 0x4E4F534A:
                        raise ValueError('Invalid VRM binary chunk.')
                    out.write(chdr)
                    left = csize
                    while left:
                        buf = src.read(min(left, 1024 * 1024))
                        if not buf:
                            raise ValueError('Truncated VRM binary chunk.')
                        out.write(buf)
                        left -= len(buf)
                    rem -= csize + 8
                out.flush()
                os.fsync(out.fileno())
        tmp.replace(fp)
        return {**receipt, 'bytes': fp.stat().st_size}
    finally:
        tmp.unlink(missing_ok=True)
