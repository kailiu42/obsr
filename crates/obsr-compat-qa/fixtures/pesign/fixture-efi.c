// SPDX-License-Identifier: GPL-2.0-only
typedef unsigned long long efi_status;
typedef __WCHAR_TYPE__ efi_char;

struct text_output {
	void *reset;
	efi_status (__attribute__((ms_abi)) *write)(struct text_output *,
						  const efi_char *);
};

/* UEFI x64 System Table prefix through ConOut. */
struct system_table {
	unsigned long long signature;
	unsigned int revision, header_size, crc32, reserved;
	const efi_char *firmware_vendor;
	unsigned int firmware_revision;
	void *console_in_handle, *console_in, *console_out_handle;
	struct text_output *console_out;
};

static const efi_char message[] = L"OBSR pesign compatibility fixture\r\n";
/* This data pointer gives the PE loader an actual base relocation to apply. */
static const efi_char *volatile greeting = message;

efi_status __attribute__((ms_abi))
efi_main(void *image_handle __attribute__((unused)), struct system_table *table)
{
	return table->console_out->write(table->console_out, greeting);
}
