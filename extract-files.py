#!/usr/bin/env -S PYTHONPATH=../../../tools/extract-utils python3
#
# SPDX-FileCopyrightText: 2024 The LineageOS Project
# SPDX-License-Identifier: Apache-2.0
#

from extract_utils.fixups_blob import (
    blob_fixup,
    blob_fixups_user_type,
)
from extract_utils.fixups_lib import (
    lib_fixups,
    lib_fixups_user_type,
)
from extract_utils.main import (
    ExtractUtils,
    ExtractUtilsModule,
)

from pathlib import Path
import sys
sys.path.append(str(Path(__file__).resolve().parents[3] / 'hardware/oplus/extract-utils-ext'))
from extract_utils_oplus.coui_material import (blob_fixup_coui_material_capabilities, blob_fixup_coui_unpack_sources)
from extract_utils_oplus.consumerir import blob_fixup_consumerir_sdk

namespace_imports = [
    'device/oneplus/sm8850-common',
    'hardware/oplus',
    'hardware/qcom-caf/sm8850',
    'hardware/qcom-caf/wlan',
    'vendor/qcom/opensource/commonsys/display',
    'vendor/qcom/opensource/commonsys-intf/display',
    'vendor/qcom/opensource/dataservices',
]


def lib_fixup_odm_suffix(lib: str, partition: str, *args, **kwargs):
    return f'{lib}_{partition}' if partition == 'odm' else None


def lib_fixup_vendor_suffix(lib: str, partition: str, *args, **kwargs):
    return f'{lib}_{partition}' if partition == 'vendor' else None


def lib_fixup_stock_oplus_interface(lib: str, partition: str, *args, **kwargs):
    # Match the actual COS17 OEM ABI. Project V3 also has a different API
    # hash from our frozen source interface despite sharing the version.
    return f'{lib}_stock'


def lib_fixup_stock_volume_listener(lib: str, partition: str, *args, **kwargs):
    return f'{lib}_stock' if partition == 'vendor' else None


def lib_fixup_cryptoeng_camera_namespace(lib: str, partition: str, *args, **kwargs):
    # CryptoEng's ODM and system_ext prebuilts are owned by the camera tree.
    # Select the matching partition explicitly without a namespace-import cycle.
    suffix = '_odm' if partition == 'odm' else ''
    return f'//vendor/oneplus/infiniti-camera:{lib}{suffix}'


lib_fixups: lib_fixups_user_type = {
    **lib_fixups,
    'libvolumelistener': lib_fixup_stock_volume_listener,
    'vendor.oplus.hardware.cryptoeng-V1-ndk': lib_fixup_cryptoeng_camera_namespace,
    (
        'vendor.oplus.hardware.charger-V11-ndk',
        'vendor.oplus.hardware.stability.oplus_project-V3-ndk',
    ): lib_fixup_stock_oplus_interface,
    (
        'com.qualcomm.qti.dpm.api@1.0',
        'libosensenativeproxy_client',
        'libPanelChaplin',
        'vendor.oplus.hardware.cwb-V2-ndk',
        'vendor.oplus.hardware.displaycolorfeature-V1-ndk',
        'vendor.oplus.hardware.subsys-V5-ndk',
        'vendor.qti.ImsRtpService-V2-ndk',
        'vendor.qti.diaghal-V1-ndk',
        'vendor.qti.hardware.dpmaidlservice-V1-ndk',
        'vendor.qti.hardware.wifidisplaysession_aidl-V1-ndk',
        'vendor.qti.qccsyshal_aidl-V1-ndk',
        'vendor.qti.qccvndhal_aidl-V1-ndk',
    ): lib_fixup_vendor_suffix,
}

def blob_fixup_wfd_consumer_abi_guard(ctx, file, file_path, *args, **kwargs):
    """Only patch the two verified COS17 BufferQueueConsumer usage calls."""
    import re
    import struct

    data = Path(file_path).read_bytes()
    if data[:6] != b'\x7fELF\x02\x01' or struct.unpack_from('<H', data, 18)[0] != 183:
        raise ValueError('WFD compatibility fix requires a little-endian AArch64 ELF')
    shoff = struct.unpack_from('<Q', data, 40)[0]
    shsize, shnum, shstrndx = struct.unpack_from('<HHH', data, 58)
    sections = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + i * shsize)
                for i in range(shnum)]
    names_section = sections[shstrndx]
    names = data[names_section[4]:names_section[4] + names_section[5]]
    text = [s for s in sections if names[s[0]:].split(b'\0', 1)[0] == b'.text']
    calls = [m.start() for m in re.finditer(re.escape(bytes.fromhex('e8 5e 40 f9')), data)]
    # ldr x8,[x23,#0xb8]; mov x0,x21; mov x1,x22; blr x8
    args_and_call = bytes.fromhex('e0 03 15 aa e1 03 16 aa 00 01 3f d6')
    if (len(text) != 1 or len(calls) != 2 or any(
            pos % 4 or not (text[0][4] <= pos and pos + 16 <= text[0][4] + text[0][5])
            or data[pos + 4:pos + 16] != args_and_call for pos in calls)):
        raise ValueError('Unexpected WFD BufferQueueConsumer call layout; review the new blob ABI')


blob_fixups: blob_fixups_user_type = {
    'odm/bin/hw/vendor.oplus.hardware.esim@1.0-service': blob_fixup()
        .add_needed('libshims_esim.oplus.so'),
    'vendor/etc/perf/perfboostsconfig.xml': blob_fixup()
        .patch_file('patches/perfboostsconfig.xml.patch'),
    'vendor/etc/perf/perfconfigstore.xml': blob_fixup()
        .patch_file('patches/perfconfigstore.xml.patch'),
    'vendor/etc/sensors/hals.conf': blob_fixup()
        .regex_replace(r'sensors\.qsh\.so', 'sensors.fusionlight.so'),
    'product/app/ConsumerIRApp/ConsumerIRApp.apk': blob_fixup()
        .call(blob_fixup_coui_unpack_sources)
        .call(blob_fixup_coui_material_capabilities)
        .call(blob_fixup_consumerir_sdk)
        .apktool_pack()
        .stripzip(),
    'odm/bin/hw/vendor.oplus.hardware.biometrics.fingerprint@2.1-service_uff': blob_fixup()
        .add_needed('libshims_aidl_fingerprint_v3.oplus.so'),
    (
        'odm/bin/hw/vendor-oplus-hardware-touch-V2-hbp5-service',
        'odm/bin/hw/vendor.oplus.hardware.biometrics.fingerprint@2.1-service_uff',
        'odm/bin/touchDaemon',
        'odm/lib64/libdisplayadfr2minfps_qcom.so',
        'odm/lib64/libdisplayfossfeature_nature.so',
        'odm/lib64/libstc_color_feature.so',
        'vendor/bin/hw/audiohalservice.qti',
        'vendor/bin/hw/vendor.qti.hardware.display.composer-service',
        'vendor/bin/poweropt-service',
        'vendor/bin/qsap_mpamsvc',
        'vendor/bin/qvrdatauploader',
        'vendor/lib64/hw/libaudioeffecthal.qti.so',
        'vendor/lib64/libaodoptfeature.so',
        'vendor/lib64/libapengine.so',
        'vendor/lib64/libcamerapoweroptfeature.so',
        'vendor/lib64/libgamepoweroptfeature.so',
        'vendor/lib64/liblearningmodule.so',
        'vendor/lib64/liboffscreenpoweroptfeature.so',
        'vendor/lib64/libpowercallback.so',
        'vendor/lib64/libpowercore.so',
        'vendor/lib64/libpsmoptfeature.so',
        'vendor/lib64/libsdmclient.so',
        'vendor/lib64/libstandbyfeature.so',
        'vendor/lib64/libvideooptfeature.so',
        'vendor/lib64/soundfx/libquasar.so',
    ): blob_fixup()
        .replace_needed('libtinyxml2.so', 'libtinyxml2-v36.so'),
    'odm/etc/gps.conf': blob_fixup()
        .binary_regex_replace(b'com.oplus.locationproxy', b'com.google.android.carrierlocation')
        .binary_regex_replace(b'DEBUG_LEVEL = 3', b'DEBUG_LEVEL = 2'),
    'odm/etc/init/init.network.rc': blob_fixup()
        .regex_replace(r'/\* (Huo\.Chen@SYSTEM\.RF, 2024/09/06, Add for ICC) \*/', r'# \1'),
    'odm/etc/izat.conf': blob_fixup()
        .regex_replace(r'(PROCESS_NAME=xtra-daemon\nPROCESS_ARGUMENT=\nPROCESS_STATE=)ENABLED', r'\1DISABLED'),
    'odm/lib64/libqti-radio-service.so': blob_fixup()
        .replace_needed('vendor.oplus.hardware.subsys_radio-V1-ndk.so', 'vendor.oplus.hardware.subsys_radio-compat-V1-ndk.so'),
    'product/etc/sysconfig/com.android.hotwordenrollment.common.util.xml': blob_fixup()
        .regex_replace('/my_product', '/product'),
    'vendor/etc/seccomp_policy/syshealthmon.policy': blob_fixup()
        .add_line_if_missing('clock_gettime: 1'),
    'vendor/etc/init/vendor.dpmd.rc': blob_fixup()
        .regex_replace(
            r'(    group system readproc inet radio wakelock oem_2901\n)(    disabled)',
            r'\1    interface aidl vendor.qti.hardware.dpmaidlservice.IDpmService/default\n\2',
        ),
    'system_ext/bin/horae': blob_fixup()
        .replace_needed('libprotobuf-cpp-lite.so', 'libprotobuf-cpp-lite-21.12.so'),
    'system_ext/lib64/libwfdnative.so': blob_fixup()
        .add_needed('libinput_shim.so'),
    # Keep the Dolby Vision codec include in the stock vendor-audio include slot.
    # Android selects the _vendor XML variant on this device.
    (
        'vendor/etc/media_codecs_canoe_sku1.xml',
        'vendor/etc/media_codecs_canoe_sku1_vendor.xml',
        'vendor/etc/media_codecs_canoe_sku2.xml',
        'vendor/etc/media_codecs_canoe_sku2_vendor.xml',
        'vendor/etc/media_codecs_canoe_sku3.xml',
        'vendor/etc/media_codecs_canoe_sku3_vendor.xml',
        'vendor/etc/media_codecs_canoe_v1.xml',
        'vendor/etc/media_codecs_canoe_v1_vendor.xml',
        'vendor/etc/media_codecs_canoe_v2.xml',
        'vendor/etc/media_codecs_canoe_v2_vendor.xml',
    ): blob_fixup()
        .regex_replace('.*media_codecs_(google_audio|google_c2|google_telephony|google_video).*\n', '')
        .regex_replace('media_codecs_vendor_audio', 'media_codecs_dolby_vision'),
    (
        'vendor/etc/vintf/manifest/c2_manifest_vendor.xml',
        'vendor/etc/vintf/manifest/c2_manifest_vendor_audio.xml',
    ): blob_fixup()
        .regex_replace(r'(<name>android.hardware.media.c2</name>)(?:\s*<version>\d+</version>)?', r'\1\n        <version>2</version>'),
    # Retain the stock audio core AIDL version (Jonas' 5709a47).
    # This 16.0.8 Bluetooth blob imports only three AudioDeviceDescription
    # constants exported by V4, which the stock audio.core-V3 also uses.
    'vendor/lib64/hw/android.hardware.bluetooth.audio_sw.so': blob_fixup()
        .replace_needed('android.media.audio.common.types-V5-ndk.so',
                        'android.media.audio.common.types-V4-ndk.so'),
    'vendor/lib64/libaudioserviceexampleimpl.so': blob_fixup()
        .add_needed('libaudioutils_shim.so')
        .add_needed('libbluetooth_audio_session_aidl_shim.so'),
    (
        'vendor/lib64/libcwb_qcom_aidl.so',
        'vendor/lib64/libhwcsensor.so',
        'vendor/lib64/libsdmclient.so',
    ): blob_fixup()
        .replace_needed('vendor.qti.hardware.display.config-V11-ndk.so', 'vendor.qti.hardware.display.config-V13-ndk.so'),
    (
        'vendor/lib64/libpwirishalwrapper.so',
        'vendor/lib64/libqcodec2_core.so',
        'vendor/lib64/libsdmclient.so',
    ): blob_fixup()
        .replace_needed('android.hardware.graphics.common-V5-ndk.so', 'android.hardware.graphics.common-V7-ndk.so'),
    'vendor/lib64/libpwirishalwrapper.so': blob_fixup()
        .replace_needed('android.hardware.graphics.composer3-V3-ndk.so', 'android.hardware.graphics.composer3-V4-ndk.so'),
    'vendor/lib64/libsdmcore.so': blob_fixup()
        .binary_regex_replace(
            b'/my_product/vendor/etc/display_apollo_list.xml',
            b'/vendor/etc/oplus_disp/display_apollo_list.xml',
        )
        .binary_regex_replace(
            b'/my_product/vendor/etc/display_apollo_list_',
            b'/vendor/etc/oplus_disp/display_apollo_list_',
        )
        .binary_regex_replace(
            b'/my_product/vendor/etc/',
            b'/vendor/etc/oplus_disp/',
        )
        .add_needed('libbase.so'),
    (
        'vendor/bin/wifi_qos_daemon',
        'vendor/lib64/libVoiceSdk.so',
        'vendor/lib64/libcapiv2uvvendor.so',
        'vendor/lib64/liblistensoundmodel2vendor.so',
    ): blob_fixup()
        .replace_needed('libtensorflowlite_c.so', 'libtensorflowlite_c_vendor.so'),
    'vendor/etc/public.libraries.txt': blob_fixup()
        .add_line_if_missing('libarcsoft_hdr_couple_api.so')
        .add_line_if_missing('libarcsoft_high_dynamic_range_couple.so')
        .add_line_if_missing('libarcsoft_smart_denoise.so')
        .add_line_if_missing('libarcsoft_turbo_hdr_raw.so')
        .add_line_if_missing('libarcsoft_turbo_raw.so')
        .add_line_if_missing('libarcsoft_qnnhtp.so')
        .add_line_if_missing('libQnnHtp.so')
        .add_line_if_missing('libQnnSystem.so')
        .add_line_if_missing('libQnnHtpV81Stub.so')
        .add_line_if_missing('libQnnGpu.so'),
    'vendor/usr/keylayout/gpio-keys.kl': blob_fixup()
        .add_line_if_missing('key 735   ASSIST'),
    # Preserve the already verified Android 17 WFD compatibility fixes.
    'system_ext/lib64/libwfdcommonutils.so': blob_fixup()
        .remove_needed('libheif.so'),
    'system_ext/lib64/libwfdmmsrc_system.so': blob_fixup()
        .replace_needed('libaudioclient.so', 'libaudiobase.so'),
    'system_ext/lib64/libwfdavenhancements.so': blob_fixup()
        .call(blob_fixup_wfd_consumer_abi_guard, need_tmp_dir=False)
        .binary_regex_replace(b'\xe8\\\x5e\x40\xf9', b'\xe8\x5a\x40\xf9'),
    'system_ext/lib64/libwfdservice.so': blob_fixup()
        .add_needed('libaudiobase.so')
        .replace_needed('android.media.audio.common.types-V4-cpp.so',
                        'android.media.audio.common.types-V5-cpp.so'),
    # Retain the Lineage 24 adaptation already present in the former A17 tree:
    # the current libcodec2_aidl_noisurface bridge uses media.c2 AIDL V2.
    (
        'vendor/bin/hw/vendor.qti.media.c2@1.0-service',
        'vendor/bin/hw/vendor.qti.media.c2audio@1.0-service',
    ): blob_fixup()
        .replace_needed('android.hardware.media.c2-V1-ndk.so',
                        'android.hardware.media.c2-V2-ndk.so'),
}  # fmt: skip

module = ExtractUtilsModule(
    'sm8850-common',
    'oneplus',
    blob_fixups=blob_fixups,
    lib_fixups=lib_fixups,
    namespace_imports=namespace_imports,
)
module.add_proprietary_file('proprietary-files-phone.txt').add_copy_files_guard(
    'TARGET_IS_TABLET', 'true', invert=True
)

if __name__ == '__main__':
    utils = ExtractUtils.device(module)
    utils.run()
