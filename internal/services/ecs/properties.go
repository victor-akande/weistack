package ecs

import (
	"cmp"
	"slices"
	"strconv"
	"strings"
)

// configProperties is a server as Config shows it in properties, with
// the keys of Huawei's example [rms_04_0401], written out here rather
// than converted: the example keeps the "Os" prefix (OsExtStsVmState)
// that EVS's example drops (C-048-5). It is built from the record alone, so a capture calls no
// other service: security groups carry their IDs, addresses the fixed
// ones, metadata the platform's keys and none of the user's, and user
// data is never included.
func (s *Service) configProperties(srv Server) map[string]any {
	vm, power := vmState(srv.Status)
	flavor := map[string]any{"id": srv.Flavor, "name": srv.Flavor, "disk": "0", "vcpus": "", "ram": ""}
	if f, ok := s.FlavorByName(srv.Flavor); ok {
		flavor["vcpus"], flavor["ram"] = strconv.Itoa(f.VCPUs), strconv.Itoa(f.RAM)
	}
	// Sorted, so an order change alone records no UPDATE (C-048-3).
	ids := slices.Sorted(slices.Values(srv.SecurityGroups))
	nics := slices.Clone(srv.NICs)
	slices.SortFunc(nics, func(a, b NIC) int { return cmp.Or(cmp.Compare(a.IP, b.IP), cmp.Compare(a.PortID, b.PortID)) })
	groups := make([]any, 0, len(ids))
	for _, id := range ids {
		groups = append(groups, map[string]any{"id": id})
	}
	addrs := make([]any, 0, len(srv.NICs))
	for _, nic := range nics {
		addrs = append(addrs, map[string]any{
			"OsExtIpsType": "fixed", "OsExtIpsPortId": nic.PortID, "addr": nic.IP, "version": 4, "OsExtIpsMacAddr": nic.MAC,
		})
	}
	return map[string]any{
		"status": srv.Status,
		"osextsrvattr": map[string]any{
			"host": "pod01." + srv.AvailabilityZone, "instanceName": srv.InstanceName, "hostName": srv.Name,
			"hypervisorHostName": "nova001@" + srv.AvailabilityZone, "kernelId": "", "ramdiskId": "",
			"reservationId": srv.ReservationID, "launchIndex": srv.LaunchIndex,
		},
		"progress":      0,
		"hostId":        srv.HostID,
		"hostName":      srv.Name,
		"hostStatus":    "UP",
		"locked":        false,
		"userId":        srv.UserID,
		"flavor":        flavor,
		"securityGroup": groups,
		"addresses":     addrs,
		"accessIpv4":    "",
		"accessIpv6":    "",
		"configDrive":   "",
		"metadata": map[string]any{
			"chargingMode": "0", "meteringImageType": srv.ImageType, "imageName": srv.ImageName,
			"meteringImageId": srv.ImageID, "meteringResourcesPerCode": srv.Flavor + "." + strings.ToLower(srv.OSType),
			"vpcId": srv.VPCID, "osBit": srv.OSBit, "osType": srv.OSType,
		},
		"OsExtStsVmState":    vm,
		"OsExtStsPowerState": power,
		"OsDcfDiskConfig":    "MANUAL",
		"OsSrvUsgLaunchedAt": srv.LaunchedAt,
		"OsExtAz":            srv.AvailabilityZone,
	}
}
