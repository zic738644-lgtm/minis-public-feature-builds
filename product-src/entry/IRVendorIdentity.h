// Generated from immutable original Mach-O, not the installed device.
#pragma once
struct IRVendorMask { size_t offset; size_t length; };
struct IRVendorPage { size_t offset; size_t length; size_t hashOffset; unsigned hashType; size_t hashSize; };
static const char IRVendorNormalizedSHA[] = "f325f4ede670f1dbfe771ce058917575a39bc978cd839233fa342a10192462b7";
static const IRVendorMask IRVendorMasks[] = {
    {16512, 8},
    {141542, 20},
    {142500, 32},
    {147584, 8},
    {272630, 20},
    {273588, 32},
};
static const IRVendorPage IRVendorPages[] = {
    {16384, 4096, 141542, 1, 20},
    {16384, 4096, 142500, 2, 32},
    {147456, 4096, 272630, 1, 20},
    {147456, 4096, 273588, 2, 32},
};
