package sdk

import (
	"crypto/rand"
	"fmt"
	"strings"
	"testing"

	ecs "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/ecs/v2/model"
	evs "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/evs/v2/model"
	iam "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/iam/v3/model"
	v5 "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/iam/v5/model"
	ims "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/ims/v2/model"
	kms "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/kms/v2/model"
	v2 "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/vpc/v2/model"
)

// TestDiskKeyConditions: a user with no KMS permission, whose policy
// allows creating volumes and servers only with disks encrypted with one
// key (evs:KmsKeyId, ecs:KmsKeyId), creates both with that key. With
// another key, the default key or none, it is refused under
// -iam=enforce, and nothing is made; in accept mode all succeed.
func TestDiskKeyConditions(t *testing.T) {
	t.Parallel()
	ak, sk := signingAK("AKDISKKEYS0000000000"), signingSK()
	admin, admin5 := iamClientsAs(t, ak, sk)
	suffix := strings.ToLower(rand.Text()[:6])

	keys := kmsAs(t, ak, sk)
	newKey := func(name string) string {
		t.Helper()
		k, err := keys.CreateKey(&kms.CreateKeyRequest{Body: &kms.CreateKeyRequestBody{KeyAlias: name + suffix}})
		if err != nil {
			t.Fatalf("CreateKey: %v", err)
		}
		id := *k.KeyInfo.KeyId
		t.Cleanup(func() {
			_, _ = keys.DeleteKey(&kms.DeleteKeyRequest{Body: &kms.ScheduleKeyDeletionRequestBody{KeyId: id, PendingDays: "7"}})
		})
		return id
	}
	mine, other := newKey("sdk-disk-mine-"), newKey("sdk-disk-other-")

	u, err := admin5.CreateUserV5(&v5.CreateUserV5Request{Body: &v5.CreateUserReqBody{Name: "sdk-disk-" + suffix, Enabled: true}})
	if err != nil {
		t.Fatalf("CreateUserV5: %v", err)
	}
	uid := u.User.UserId
	t.Cleanup(func() { _, _ = admin5.DeleteUserV5(&v5.DeleteUserV5Request{UserId: uid}) })
	cred, err := admin.CreatePermanentAccessKey(&iam.CreatePermanentAccessKeyRequest{Body: &iam.CreatePermanentAccessKeyRequestBody{
		Credential: &iam.CreateCredentialOption{UserId: uid},
	}})
	if err != nil {
		t.Fatalf("CreatePermanentAccessKey: %v", err)
	}
	doc := fmt.Sprintf(`{"Version":"5.0","Statement":[
		{"Effect":"Allow","Action":["evs:volumes:create"],"Condition":{"StringEquals":{"evs:KmsKeyId":[%[1]q]}}},
		{"Effect":"Allow","Action":["ecs:cloudServers:createServers"],"Condition":{
			"ForAllValues:StringEquals":{"ecs:KmsKeyId":[%[1]q]},"Bool":{"evs:Encrypted":["true"]}}}]}`, mine)
	p, err := admin5.CreatePolicyV5(&v5.CreatePolicyV5Request{Body: &v5.CreatePolicyReqBody{PolicyName: "sdk-disk-" + suffix, PolicyDocument: doc}})
	if err != nil {
		t.Fatalf("CreatePolicyV5: %v", err)
	}
	pid := p.Policy.PolicyId
	if _, err := admin5.AttachUserPolicyV5(&v5.AttachUserPolicyV5Request{PolicyId: pid, Body: &v5.AttachUserPolicyReqBody{UserId: uid}}); err != nil {
		t.Fatalf("AttachUserPolicyV5: %v", err)
	}
	t.Cleanup(func() {
		_, _ = admin5.DetachUserPolicyV5(&v5.DetachUserPolicyV5Request{PolicyId: pid, Body: &v5.DetachUserPolicyReqBody{UserId: uid}})
		_, _ = admin5.DeletePolicyV5(&v5.DeletePolicyV5Request{PolicyId: pid})
	})
	check := func(what string, err error, allowed bool) {
		t.Helper()
		if allowed || !enforcing {
			if err != nil {
				t.Errorf("%s: %v", what, err)
			}
			return
		}
		denialOf(t, err, "WeiStack.0403")
	}

	// Volumes.
	disks, userDisks := evsAs(t, ak, sk), evsAs(t, cred.Credential.Access, cred.Credential.Secret)
	name := "sdk-disk-" + suffix
	made := 0
	volume := func(what string, meta map[string]string, allowed bool) {
		t.Helper()
		res, err := userDisks.CreateVolume(&evs.CreateVolumeRequest{Body: &evs.CreateVolumeRequestBody{Volume: &evs.CreateVolumeOption{
			AvailabilityZone: region + "a", Name: &name, Size: 10,
			VolumeType: evs.GetCreateVolumeOptionVolumeTypeEnum().SSD, Metadata: meta,
		}}})
		check("CreateVolume with "+what, err, allowed)
		if err == nil && res.VolumeIds != nil {
			for _, id := range *res.VolumeIds {
				made++
				waitEVSJob(t, disks, *res.JobId)
				t.Cleanup(func() { _, _ = disks.DeleteVolume(&evs.DeleteVolumeRequest{VolumeId: id}) })
			}
		}
	}
	volume("the allowed key", map[string]string{"__system__encrypted": "1", "__system__cmkid": mine}, true)
	volume("another key", map[string]string{"__system__encrypted": "1", "__system__cmkid": other}, false)
	volume("the default key", map[string]string{"__system__encrypted": "1"}, false)
	volume("no encryption", nil, false)
	listed, err := disks.ListVolumes(&evs.ListVolumesRequest{Name: &name})
	if err != nil || listed.Volumes == nil || len(*listed.Volumes) != made {
		t.Errorf("ListVolumes = %+v, %v; want the %d created", listed, err, made)
	}

	// Servers.
	net := vpcAs(t, ak, sk)
	vc, err := net.CreateVpc(&v2.CreateVpcRequest{Body: &v2.CreateVpcRequestBody{Vpc: &v2.CreateVpcOption{Name: &name, Cidr: ptr("172.30.0.0/16")}}})
	if err != nil {
		t.Fatalf("CreateVpc: %v", err)
	}
	vpcID := vc.Vpc.Id
	t.Cleanup(func() { _, _ = net.DeleteVpc(&v2.DeleteVpcRequest{VpcId: vpcID}) })
	sc, err := net.CreateSubnet(&v2.CreateSubnetRequest{Body: &v2.CreateSubnetRequestBody{Subnet: &v2.CreateSubnetOption{
		Name: name, Cidr: "172.30.1.0/24", GatewayIp: "172.30.1.1", VpcId: vpcID,
	}}})
	if err != nil {
		t.Fatalf("CreateSubnet: %v", err)
	}
	subnetID := sc.Subnet.Id
	t.Cleanup(func() {
		eventually(t, "the subnet to be deleted", func() bool {
			_, err := net.DeleteSubnet(&v2.DeleteSubnetRequest{VpcId: vpcID, SubnetId: subnetID})
			return err == nil
		})
	})
	images, err := newIMS(t).ListImages(&ims.ListImagesRequest{Name: ptr("Ubuntu 22.04 server 64bit")})
	if err != nil || images.Images == nil || len(*images.Images) != 1 {
		t.Fatalf("finding the Ubuntu image: %+v, %v", images, err)
	}
	compute := ecsIn(t, ak, sk, projectID)
	userCompute := ecsIn(t, cred.Credential.Access, cred.Credential.Secret, projectID)
	server := func(what, rootKey, dataKey string, allowed bool) {
		t.Helper()
		root := &ecs.PostPaidServerRootVolume{Volumetype: ecs.GetPostPaidServerRootVolumeVolumetypeEnum().SSD}
		if rootKey != "" {
			root.Metadata = &ecs.PostPaidServerRootVolumeMetadata{SystemEncrypted: ptr("1"), SystemCmkid: &rootKey}
		}
		data := ecs.PostPaidServerDataVolume{Volumetype: ecs.GetPostPaidServerDataVolumeVolumetypeEnum().SSD, Size: 10}
		if dataKey != "" {
			data.Metadata = &ecs.PostPaidServerDataVolumeMetadata{SystemEncrypted: ptr("1"), SystemCmkid: &dataKey}
		}
		res, err := userCompute.CreatePostPaidServers(&ecs.CreatePostPaidServersRequest{Body: &ecs.CreatePostPaidServersRequestBody{
			Server: &ecs.PostPaidServer{
				Name: name, FlavorRef: "s6.large.2", ImageRef: (*images.Images)[0].Id, Vpcid: vpcID,
				Nics:       []ecs.PostPaidServerNic{{SubnetId: &subnetID}},
				RootVolume: root, DataVolumes: &[]ecs.PostPaidServerDataVolume{data},
			},
		}})
		check("CreatePostPaidServers with "+what, err, allowed)
		if err != nil || res.ServerIds == nil {
			return
		}
		for _, id := range *res.ServerIds {
			eventually(t, "the server to become ACTIVE", func() bool {
				s, err := compute.ShowServer(&ecs.ShowServerRequest{ServerId: id})
				return err == nil && s.Server.Status == "ACTIVE"
			})
			t.Cleanup(func() {
				_, _ = compute.DeleteServers(&ecs.DeleteServersRequest{Body: &ecs.DeleteServersRequestBody{
					Servers: []ecs.ServerId{{Id: id}}, DeleteVolume: ptr(true),
				}})
			})
		}
	}
	server("the allowed key on both disks", mine, mine, true)
	server("another key on the system disk", other, mine, false)
	server("another key on the data disk", mine, other, false)
	server("an unencrypted data disk", mine, "", false)
}
