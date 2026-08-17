# TP-Link 7DR7299 Config Tool

A Python utility to decrypt, inspect, modify, and re-encrypt TP-Link 7DR7299 `config.bin` configuration files.

The tool was reversed from the TP-Link `dms` binary and supports the `SDMP-CONFIG` container format used by the observed firmware build.

## Requirements

- Python 3.10 or newer
- PyCryptodome

Install the required dependency:

```bash
pip install pycryptodome
```

## Decrypt a configuration file


```bash
python tplink_config.py decrypt config.bin config_decrypted.json
```
This decrypts config.bin and exports its configuration modules to config_decrypted.json.

## Edit the decrypted JSON
Open config_decrypted.json in a text editor and modify the configuration values you need.

Do not remove or modify _flash_region_hex unless you understand the device-specific flash data it contains. It is required when rebuilding the configuration file.

## Encrypt the modified configuration


```bash
python tplink_config.py encrypt config_decrypted.json config_new.bin
```
This rebuilds and encrypts the configuration into config_new.bin.

## Verify a configuration file

```bash
python tplink_config.py verify config.bin
```
This checks the MD5 integrity chain of a config.bin file.

## Notes
Always keep an untouched backup of the original config.bin before making changes.

The DES and MD5 keys in the script were extracted from a specific dms firmware binary. They may not work with different TP-Link models or firmware versions.

## License
This project is licensed under the MIT License. See the LICENSE file for details.

## Disclaimer
This is an unofficial research and interoperability tool. It is not affiliated with, endorsed by, or supported by TP-Link.

The MIT License applies only to the original source code in this repository. It does not grant rights to TP-Link firmware, binaries, trademarks, device credentials, certificates, serial numbers, or configuration backups.

Use this tool only with devices and configuration files that you own or are authorized to administer. You are responsible for any changes made to your device configuration.