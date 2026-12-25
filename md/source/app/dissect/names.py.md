# `app/dissect/names.py`

- SHA-256: `b70c6b27e07853155f824d6282319d3d3b2c10b598c457bdabd8ad59318af234`
- EOL: `lf`

````python
"""Constant tables shared by the dissectors."""

ETHERTYPES = {0x0800: "IPv4", 0x0806: "ARP", 0x86DD: "IPv6", 0x8100: "802.1Q VLAN", 0x88A8: "802.1ad QinQ",
              0x8863: "PPPoE Discovery", 0x8864: "PPPoE Session", 0x88CC: "LLDP", 0x888E: "802.1X", 0x8847: "MPLS",
              0x88E5: "MACsec", 0x8892: "PROFINET", 0x88A4: "EtherCAT", 0x88F7: "PTP", 0x0842: "Wake-on-LAN"}

IP_PROTOS = {0: "HOPOPT", 1: "ICMP", 2: "IGMP", 4: "IPIP", 6: "TCP", 17: "UDP", 41: "IPv6", 43: "Routing", 44: "Fragment",
             47: "GRE", 50: "ESP", 51: "AH", 58: "ICMPv6", 59: "NoNext", 60: "DestOpts", 89: "OSPF", 103: "PIM",
             112: "VRRP", 132: "SCTP"}

ICMP_TYPES = {0: "Echo (ping) reply", 3: "Destination unreachable", 4: "Source quench", 5: "Redirect",
              8: "Echo (ping) request", 9: "Router advertisement", 10: "Router solicitation",
              11: "Time-to-live exceeded", 12: "Parameter problem", 13: "Timestamp request", 14: "Timestamp reply"}
ICMP_UNREACH = {0: "Network unreachable", 1: "Host unreachable", 2: "Protocol unreachable", 3: "Port unreachable",
                4: "Fragmentation needed", 5: "Source route failed", 9: "Network administratively prohibited",
                10: "Host administratively prohibited", 13: "Communication administratively filtered"}
ICMP6_TYPES = {1: "Destination unreachable", 2: "Packet too big", 3: "Time exceeded", 4: "Parameter problem",
               128: "Echo (ping) request", 129: "Echo (ping) reply", 130: "Multicast listener query",
               131: "Multicast listener report", 132: "Multicast listener done", 133: "Router solicitation",
               134: "Router advertisement", 135: "Neighbor solicitation", 136: "Neighbor advertisement",
               137: "Redirect", 143: "Multicast listener report v2"}

SERVICES = {20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 67: "dhcp", 68: "dhcp", 69: "tftp",
            80: "http", 110: "pop3", 123: "ntp", 137: "nbns", 138: "nbdgm", 139: "nbss", 143: "imap", 161: "snmp",
            162: "snmptrap", 389: "ldap", 443: "https", 445: "smb", 465: "smtps", 502: "modbus", 514: "syslog",
            546: "dhcpv6", 547: "dhcpv6", 554: "rtsp", 587: "submission", 636: "ldaps", 853: "dns-tls", 993: "imaps",
            995: "pop3s", 1433: "mssql", 1521: "oracle", 1883: "mqtt", 1900: "ssdp", 3306: "mysql", 3389: "rdp",
            3478: "stun", 4789: "vxlan", 5060: "sip", 5353: "mdns", 5355: "llmnr", 5432: "postgres", 5683: "coap",
            6379: "redis", 8080: "http-alt", 8443: "https-alt", 8883: "mqtts", 27017: "mongodb", 51820: "wireguard"}

DNS_TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 13: "HINFO", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV",
             35: "NAPTR", 41: "OPT", 43: "DS", 46: "RRSIG", 47: "NSEC", 48: "DNSKEY", 64: "SVCB", 65: "HTTPS",
             252: "AXFR", 255: "ANY", 257: "CAA"}
DNS_RCODES = {0: "No error", 1: "Format error", 2: "Server failure", 3: "No such name", 4: "Not implemented", 5: "Refused"}

DHCP_TYPES = {1: "Discover", 2: "Offer", 3: "Request", 4: "Decline", 5: "ACK", 6: "NAK", 7: "Release", 8: "Inform"}

TLS_VERSIONS = {0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2", 0x0304: "TLS 1.3",
                0xFEFF: "DTLS 1.0", 0xFEFD: "DTLS 1.2", 0xFEFC: "DTLS 1.3"}
TLS_CONTENT = {20: "Change Cipher Spec", 21: "Alert", 22: "Handshake", 23: "Application Data", 24: "Heartbeat"}
TLS_HANDSHAKE = {0: "Hello Request", 1: "Client Hello", 2: "Server Hello", 4: "New Session Ticket", 5: "End Of Early Data",
                 8: "Encrypted Extensions", 11: "Certificate", 12: "Server Key Exchange", 13: "Certificate Request",
                 14: "Server Hello Done", 15: "Certificate Verify", 16: "Client Key Exchange", 20: "Finished",
                 22: "Certificate Status", 24: "Key Update"}
TLS_ALERTS = {0: "Close Notify", 10: "Unexpected Message", 20: "Bad Record MAC", 40: "Handshake Failure",
              42: "Bad Certificate", 43: "Unsupported Certificate", 44: "Certificate Revoked", 45: "Certificate Expired",
              46: "Certificate Unknown", 47: "Illegal Parameter", 48: "Unknown CA", 49: "Access Denied", 50: "Decode Error",
              51: "Decrypt Error", 70: "Protocol Version", 71: "Insufficient Security", 80: "Internal Error",
              86: "Inappropriate Fallback", 90: "User Canceled", 109: "Missing Extension", 110: "Unsupported Extension",
              112: "Unrecognized Name", 116: "Certificate Required", 120: "No Application Protocol"}
TLS_CIPHERS = {0x000A: "TLS_RSA_WITH_3DES_EDE_CBC_SHA", 0x002F: "TLS_RSA_WITH_AES_128_CBC_SHA",
               0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA", 0x003C: "TLS_RSA_WITH_AES_128_CBC_SHA256",
               0x003D: "TLS_RSA_WITH_AES_256_CBC_SHA256", 0x0004: "TLS_RSA_WITH_RC4_128_MD5", 0x0005: "TLS_RSA_WITH_RC4_128_SHA",
               0x009C: "TLS_RSA_WITH_AES_128_GCM_SHA256", 0x009D: "TLS_RSA_WITH_AES_256_GCM_SHA384",
               0x009E: "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", 0x009F: "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
               0x00FF: "TLS_EMPTY_RENEGOTIATION_INFO_SCSV", 0x1301: "TLS_AES_128_GCM_SHA256",
               0x1302: "TLS_AES_256_GCM_SHA384", 0x1303: "TLS_CHACHA20_POLY1305_SHA256",
               0xC009: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", 0xC00A: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
               0xC013: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", 0xC014: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
               0xC023: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", 0xC024: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
               0xC027: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", 0xC028: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
               0xC02B: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", 0xC02C: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
               0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", 0xC030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
               0xCCA8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
               0xCCA9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"}
TLS_EXTS = {0: "server_name", 1: "max_fragment_length", 5: "status_request", 10: "supported_groups", 11: "ec_point_formats",
            13: "signature_algorithms", 16: "application_layer_protocol_negotiation", 18: "signed_certificate_timestamp",
            21: "padding", 22: "encrypt_then_mac", 23: "extended_master_secret", 27: "compress_certificate",
            35: "session_ticket", 41: "pre_shared_key", 42: "early_data", 43: "supported_versions", 44: "cookie",
            45: "psk_key_exchange_modes", 49: "post_handshake_auth", 50: "signature_algorithms_cert", 51: "key_share",
            57: "quic_transport_parameters", 17513: "application_settings (old)", 17613: "application_settings",
            0xFE0D: "encrypted_client_hello", 0xFF01: "renegotiation_info"}
TLS_GROUPS = {23: "secp256r1", 24: "secp384r1", 25: "secp521r1", 29: "x25519", 30: "x448", 4587: "SecP256r1MLKEM768",
              4588: "X25519MLKEM768", 25497: "X25519Kyber768Draft00"}

# Only prefixes that are certain; everything else is shown as the plain address.
OUI = {"00:50:56": "VMware", "00:0c:29": "VMware", "00:05:69": "VMware", "08:00:27": "VirtualBox", "00:15:5d": "Hyper-V",
       "52:54:00": "QEMU", "b8:27:eb": "RaspberryPi", "dc:a6:32": "RaspberryPi", "e4:5f:01": "RaspberryPi",
       "00:1a:11": "Google", "3c:5a:b4": "Google", "f4:f5:d8": "Google", "00:00:0c": "Cisco", "00:1b:63": "Apple",
       "00:03:93": "Apple", "00:e0:4c": "Realtek", "24:0a:c4": "Espressif", "30:ae:a4": "Espressif",
       "00:11:32": "Synology", "00:08:9b": "QNAP", "24:5e:be": "QNAP"}

USB_VENDORS = {0x046D: "Logitech", 0x045E: "Microsoft", 0x05AC: "Apple", 0x8087: "Intel", 0x0781: "SanDisk",
               0x0951: "Kingston", 0x0BDA: "Realtek", 0x04E8: "Samsung", 0x18D1: "Google", 0x0483: "STMicroelectronics",
               0x1A86: "QinHeng (CH340)", 0x10C4: "Silicon Labs", 0x0403: "FTDI", 0x067B: "Prolific", 0x2341: "Arduino",
               0x1D6B: "Linux Foundation", 0x1532: "Razer", 0x1B1C: "Corsair", 0x0B05: "ASUS", 0x413C: "Dell",
               0x03F0: "HP", 0x17EF: "Lenovo", 0x04F2: "Chicony", 0x2109: "VIA Labs", 0x05E3: "Genesys Logic",
               0x054C: "Sony", 0x057E: "Nintendo", 0x28DE: "Valve", 0x0930: "Toshiba", 0x1058: "Western Digital",
               0x0BC2: "Seagate", 0x2E8A: "Raspberry Pi", 0x303A: "Espressif", 0x0CF3: "Qualcomm Atheros",
               0x0A5C: "Broadcom", 0x056A: "Wacom", 0x04A9: "Canon", 0x04B8: "Epson", 0x174C: "ASMedia",
               0x152D: "JMicron", 0x1050: "Yubico", 0x2717: "Xiaomi", 0x12D1: "Huawei", 0x22D9: "OPPO"}
USB_CLASSES = {0: "Per-interface", 1: "Audio", 2: "Communications (CDC)", 3: "HID", 5: "Physical", 6: "Image", 7: "Printer",
               8: "Mass Storage", 9: "Hub", 10: "CDC Data", 11: "Smart Card", 13: "Content Security", 14: "Video",
               15: "Personal Healthcare", 16: "Audio/Video", 17: "Billboard", 0xDC: "Diagnostic", 0xE0: "Wireless Controller",
               0xEF: "Miscellaneous", 0xFE: "Application Specific", 0xFF: "Vendor Specific"}
USB_REQUESTS = {0: "GET_STATUS", 1: "CLEAR_FEATURE", 3: "SET_FEATURE", 5: "SET_ADDRESS", 6: "GET_DESCRIPTOR",
                7: "SET_DESCRIPTOR", 8: "GET_CONFIGURATION", 9: "SET_CONFIGURATION", 10: "GET_INTERFACE",
                11: "SET_INTERFACE", 12: "SYNCH_FRAME"}
USB_HID_REQUESTS = {1: "GET_REPORT", 2: "GET_IDLE", 3: "GET_PROTOCOL", 9: "SET_REPORT", 10: "SET_IDLE", 11: "SET_PROTOCOL"}
USB_CDC_REQUESTS = {0: "SEND_ENCAPSULATED_COMMAND", 1: "GET_ENCAPSULATED_RESPONSE", 0x20: "SET_LINE_CODING",
                    0x21: "GET_LINE_CODING", 0x22: "SET_CONTROL_LINE_STATE", 0x23: "SEND_BREAK"}
USB_MSC_REQUESTS = {0xFE: "GET_MAX_LUN", 0xFF: "BULK_ONLY_RESET"}
USB_DESC = {1: "DEVICE", 2: "CONFIGURATION", 3: "STRING", 4: "INTERFACE", 5: "ENDPOINT", 6: "DEVICE_QUALIFIER",
            7: "OTHER_SPEED", 8: "INTERFACE_POWER", 11: "INTERFACE_ASSOCIATION", 15: "BOS", 0x21: "HID", 0x22: "HID REPORT",
            0x24: "CS_INTERFACE", 0x25: "CS_ENDPOINT", 0x29: "HUB", 0x2A: "SS HUB", 0x30: "SS_ENDPOINT_COMPANION"}
USBD_STATUS = {0: "SUCCESS", 0x40000000: "PENDING", 0xC0000001: "CRC", 0xC0000002: "BTSTUFF",
               0xC0000003: "DATA_TOGGLE_MISMATCH", 0xC0000004: "STALL_PID", 0xC0000005: "DEV_NOT_RESPONDING",
               0xC0000006: "PID_CHECK_FAILURE", 0xC0000007: "UNEXPECTED_PID", 0xC0000008: "DATA_OVERRUN",
               0xC0000009: "DATA_UNDERRUN", 0xC000000C: "BUFFER_OVERRUN", 0xC000000D: "BUFFER_UNDERRUN",
               0xC0000011: "XACT_ERROR", 0xC0000012: "BABBLE_DETECTED", 0xC0000030: "ENDPOINT_HALTED",
               0xC0010000: "CANCELED", 0x80000200: "INVALID_URB_FUNCTION", 0x80000300: "INVALID_PARAMETER"}
URB_FUNCTIONS = {0x0000: "SELECT_CONFIGURATION", 0x0001: "SELECT_INTERFACE", 0x0002: "ABORT_PIPE", 0x0008: "CONTROL_TRANSFER",
                 0x0009: "BULK_OR_INTERRUPT_TRANSFER", 0x000A: "ISOCH_TRANSFER", 0x000B: "GET_DESCRIPTOR_FROM_DEVICE",
                 0x000C: "SET_DESCRIPTOR_TO_DEVICE", 0x000D: "SET_FEATURE_TO_DEVICE", 0x000E: "SET_FEATURE_TO_INTERFACE",
                 0x000F: "SET_FEATURE_TO_ENDPOINT", 0x0013: "GET_STATUS_FROM_DEVICE", 0x0017: "VENDOR_DEVICE",
                 0x0018: "VENDOR_INTERFACE", 0x001A: "CLASS_DEVICE", 0x001B: "CLASS_INTERFACE", 0x001E: "SYNC_RESET_PIPE_AND_CLEAR_STALL",
                 0x001F: "CLASS_OTHER", 0x0028: "GET_DESCRIPTOR_FROM_INTERFACE", 0x0032: "CONTROL_TRANSFER_EX",
                 0x0037: "BULK_OR_INTERRUPT_TRANSFER_USING_CHAINED_MDL"}
SCSI_OPS = {0x00: "Test Unit Ready", 0x03: "Request Sense", 0x12: "Inquiry", 0x15: "Mode Select(6)", 0x1A: "Mode Sense(6)",
            0x1B: "Start Stop Unit", 0x1E: "Prevent/Allow Medium Removal", 0x23: "Read Format Capacities",
            0x25: "Read Capacity(10)", 0x28: "Read(10)", 0x2A: "Write(10)", 0x2F: "Verify(10)", 0x35: "Synchronize Cache(10)",
            0x42: "Unmap", 0x5A: "Mode Sense(10)", 0x85: "ATA Pass-Through(16)", 0x88: "Read(16)", 0x8A: "Write(16)",
            0x9E: "Service Action In(16)", 0xA0: "Report LUNs", 0xA1: "ATA Pass-Through(12)", 0xA8: "Read(12)", 0xAA: "Write(12)"}

MQTT_TYPES = {1: "CONNECT", 2: "CONNACK", 3: "PUBLISH", 4: "PUBACK", 5: "PUBREC", 6: "PUBREL", 7: "PUBCOMP", 8: "SUBSCRIBE",
              9: "SUBACK", 10: "UNSUBSCRIBE", 11: "UNSUBACK", 12: "PINGREQ", 13: "PINGRESP", 14: "DISCONNECT", 15: "AUTH"}
MODBUS_FUNCS = {1: "Read Coils", 2: "Read Discrete Inputs", 3: "Read Holding Registers", 4: "Read Input Registers",
                5: "Write Single Coil", 6: "Write Single Register", 15: "Write Multiple Coils", 16: "Write Multiple Registers",
                22: "Mask Write Register", 23: "Read/Write Multiple Registers", 43: "Encapsulated Interface Transport"}
SMB2_CMDS = ["Negotiate", "Session Setup", "Logoff", "Tree Connect", "Tree Disconnect", "Create", "Close", "Flush", "Read",
             "Write", "Lock", "Ioctl", "Cancel", "Echo", "Query Directory", "Change Notify", "Query Info", "Set Info", "Oplock Break"]

````
