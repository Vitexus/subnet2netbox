import os
import ipaddress
import subprocess
import requests
import socket
from dotenv import load_dotenv
from collections import defaultdict

load_dotenv()
NETBOX_URL = os.getenv('NETBOX_URL')
NETBOX_TOKEN = os.getenv('NETBOX_TOKEN')
SUBNET = os.getenv('SUBNET')
HEADERS = {
    'Authorization': f'Token {NETBOX_TOKEN}',
    'Content-Type': 'application/json',
    'Accept': 'application/json',
}

# ANSI color codes
GREEN = '\033[92m'
ORANGE = '\033[93m'
RED = '\033[91m'
RESET = '\033[0m'

def get_mac(ip):
    try:
        output = subprocess.check_output(['sudo', 'nmap', '-sn', ip]).decode()
        for line in output.splitlines():
            if 'MAC Address:' in line:
                mac = line.split('MAC Address:')[1].split()[0].strip()
                return mac
    except Exception:
        pass
    try:
        arp_out = subprocess.check_output(['arp', '-n', ip]).decode()
        for line in arp_out.splitlines():
            if ip in line:
                parts = line.split()
                for part in parts:
                    if ':' in part and len(part) == 17:
                        return part
    except Exception:
        pass
    return None

def ask_mac(ip):
    mac = input(f'Enter MAC address for {ip} (or leave empty): ')
    return mac.strip() if mac.strip() else None

def get_device(name):
    r = requests.get(f'{NETBOX_URL}dcim/devices/?name={name}', headers=HEADERS)
    if r.status_code == 200:
        results = r.json().get('results', [])
        if results:
            return results[0]['id']
    return None

def create_device(name):
    data = {'name': name, 'device_type': 1, 'device_role': 1, 'site': 1}
    r = requests.post(f'{NETBOX_URL}dcim/devices/', headers=HEADERS, json=data)
    if r.status_code in (200, 201):
        return r.json().get('id')
    return None

def get_interface(device_id, name):
    r = requests.get(f'{NETBOX_URL}dcim/interfaces/?device_id={device_id}&name={name}', headers=HEADERS)
    if r.status_code == 200:
        results = r.json().get('results', [])
        if results:
            return results[0]['id'], results[0].get('mac_address')
    return None, None

def create_interface(device_id, name, mac):
    data = {'device': device_id, 'name': name}
    if mac:
        data['mac_address'] = mac
    r = requests.post(f'{NETBOX_URL}dcim/interfaces/', headers=HEADERS, json=data)
    if r.status_code in (200, 201):
        return r.json().get('id')
    return None

def update_interface_mac(interface_id, mac):
    data = {'mac_address': mac}
    r = requests.patch(f'{NETBOX_URL}dcim/interfaces/{interface_id}/', headers=HEADERS, json=data)
    return r.status_code in (200, 204)

def get_ip(ip):
    r = requests.get(f'{NETBOX_URL}ipam/ip-addresses/?address={ip}', headers=HEADERS)
    if r.status_code == 200:
        results = r.json().get('results', [])
        if results:
            return results[0]['id'], results[0].get('dns_name')
    return None, None

def create_ip(ip, interface_id, dns_name=None):
    data = {'address': ip, 'assigned_object_type': 'dcim.interface', 'assigned_object_id': interface_id}
    if dns_name:
        data['dns_name'] = dns_name
    r = requests.post(f'{NETBOX_URL}ipam/ip-addresses/', headers=HEADERS, json=data)
    if r.status_code in (200, 201):
        return r.json().get('id')
    return None

def update_ip_dns(ip_id, dns_name):
    data = {'dns_name': dns_name}
    r = requests.patch(f'{NETBOX_URL}ipam/ip-addresses/{ip_id}/', headers=HEADERS, json=data)
    return r.status_code in (200, 204)

def get_prefix(subnet):
    r = requests.get(f'{NETBOX_URL}ipam/prefixes/?prefix={subnet}', headers=HEADERS)
    if r.status_code == 200:
        results = r.json().get('results', [])
        if results:
            return results[0]['id']
    return None

def create_prefix(subnet):
    data = {'prefix': subnet}
    r = requests.post(f'{NETBOX_URL}ipam/prefixes/', headers=HEADERS, json=data)
    if r.status_code in (200, 201):
        return r.json().get('id')
    return None

def main():
    if not NETBOX_URL or not NETBOX_URL.startswith('http') or '/api/' not in NETBOX_URL:
        print('Error: NETBOX_URL is not set correctly in .env file. It must start with http(s) and contain /api/.')
        print('Example: https://netbox.example.com/api/')
        exit(1)
    net = ipaddress.ip_network(SUBNET)
    print(f'Working with subnet: {SUBNET}')
    prefix_id = get_prefix(SUBNET)
    if not prefix_id:
        prefix_id = create_prefix(SUBNET)
        if not prefix_id:
            print('Failed to create or find prefix in NetBox. Exiting.')
            exit(1)
        print(f'Prefix created in NetBox, ID: {prefix_id}')
    else:
        print(f'Prefix already exists in NetBox, ID: {prefix_id}')
    summary = defaultdict(list)
    for ip in net.hosts():
        ip_str = str(ip)
        print(f'Processing IP: {ip_str}')
        ping_result = subprocess.run(['ping', '-c', '1', '-W', '1', ip_str], stdout=subprocess.DEVNULL)
        ip_cidr = f'{ip_str}/32'
        try:
            dns_name = socket.gethostbyaddr(ip_str)[0]
        except Exception:
            dns_name = ''
        if ping_result.returncode != 0:
            print(f'IP {ip_str} did not respond to ping. Only creating IP record if needed.')
            ip_id, current_dns = get_ip(ip_cidr)
            if not ip_id:
                ip_id = create_ip(ip_cidr, None, dns_name)
                print(f'Created IP address: {ip_id}')
                summary['created'].append(f'IP {ip_cidr}')
            else:
                print(f'IP address already exists: {ip_id}')
                if dns_name and dns_name != current_dns:
                    updated = update_ip_dns(ip_id, dns_name)
                    if updated:
                        print(f'DNS name updated for IP {ip_id} to {dns_name}')
                        summary['updated'].append(f'IP {ip_cidr}')
                    else:
                        print(f'Failed to update DNS name for IP {ip_id}')
            continue
        mac = get_mac(ip_str)
        if ip_str == '10.11.182.65':
            if not mac:
                print('Error: MAC address for gateway 10.11.182.65 could not be found. Please check network connectivity and try again.')
                exit(1)
        else:
            if not mac:
                mac = ask_mac(ip_str)
        device_name = f'host-{ip_str}'
        device_id = get_device(device_name)
        if not device_id:
            device_id = create_device(device_name)
            print(f'Created device: {device_id}')
            summary['created'].append(f'Device {device_name}')
        else:
            print(f'Device already exists: {device_id}')
        interface_name = 'eth0'
        interface_id, current_mac = get_interface(device_id, interface_name)
        if not interface_id:
            interface_id = create_interface(device_id, interface_name, mac)
            print(f'Created interface: {interface_id}')
            summary['created'].append(f'Interface {interface_name} for {device_name}')
        else:
            print(f'Interface already exists: {interface_id}')
            if mac and mac != current_mac:
                updated = update_interface_mac(interface_id, mac)
                if updated:
                    print(f'MAC address updated for interface {interface_id}')
                    summary['updated'].append(f'Interface {interface_name} for {device_name}')
                else:
                    print(f'Failed to update MAC address for interface {interface_id}')
        ip_id, current_dns = get_ip(ip_cidr)
        if not ip_id:
            ip_id = create_ip(ip_cidr, interface_id, dns_name)
            print(f'Created IP address: {ip_id}')
            summary['created'].append(f'IP {ip_cidr}')
        else:
            print(f'IP address already exists: {ip_id}')
            if dns_name and dns_name != current_dns:
                updated = update_ip_dns(ip_id, dns_name)
                if updated:
                    print(f'DNS name updated for IP {ip_id} to {dns_name}')
                    summary['updated'].append(f'IP {ip_cidr}')
                else:
                    print(f'Failed to update DNS name for IP {ip_id}')

    # Print summary
    print('\nSummary:')
    if summary['created']:
        print(f'{GREEN}Created records:{RESET}')
        for item in summary['created']:
            print(f'{GREEN}{item}{RESET}')
    if summary['updated']:
        print(f'{ORANGE}Updated records:{RESET}')
        for item in summary['updated']:
            print(f'{ORANGE}{item}{RESET}')
    if summary['deleted']:
        print(f'{RED}Deleted records:{RESET}')
        for item in summary['deleted']:
            print(f'{RED}{item}{RESET}')

if __name__ == '__main__':
    main()
