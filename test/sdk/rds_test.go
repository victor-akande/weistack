package sdk

import (
	"crypto/rand"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/huaweicloud/huaweicloud-sdk-go-v3/core/auth/basic"
	v5 "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/iam/v5/model"
	rdsv3 "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/rds/v3"
	rds "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/rds/v3/model"
	sts "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/sts/v1/model"
	vpcv2 "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/vpc/v2"
	v2 "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/vpc/v2/model"
	vpcv3 "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/vpc/v3"
	v3 "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/vpc/v3/model"
)

func newRDS(t *testing.T) *rdsv3.RdsClient {
	t.Helper()
	return newRDSAt(t, emulatorAddr)
}

func newRDSAt(t *testing.T, addr string) *rdsv3.RdsClient {
	t.Helper()
	hc, err := rdsv3.RdsClientBuilder().
		WithEndpoints([]string{"http://rds." + region + ".myhuaweicloud.com"}).
		WithCredential(credentials(t)).
		WithHttpConfig(httpConfigAt(addr)).
		SafeBuild()
	if err != nil {
		t.Fatalf("building RDS client: %v", err)
	}
	return rdsv3.NewRdsClient(hc)
}

// rdsIn builds an RDS client that signs with ak and sk in project.
func rdsIn(t *testing.T, ak, sk, project string) *rdsv3.RdsClient {
	t.Helper()
	cred, err := basic.NewCredentialsBuilder().WithAk(ak).WithSk(sk).WithProjectId(project).SafeBuild()
	if err != nil {
		t.Fatal(err)
	}
	hc, err := rdsv3.RdsClientBuilder().
		WithEndpoints([]string{"http://rds." + region + ".myhuaweicloud.com"}).
		WithCredential(cred).
		WithHttpConfig(httpConfigAt(emulatorAddr)).
		SafeBuild()
	if err != nil {
		t.Fatalf("building RDS client: %v", err)
	}
	return rdsv3.NewRdsClient(hc)
}

// vpcV3In builds a VPC v3 client that signs with ak and sk in project.
func vpcV3In(t *testing.T, ak, sk, project string) *vpcv3.VpcClient {
	t.Helper()
	cred, err := basic.NewCredentialsBuilder().WithAk(ak).WithSk(sk).WithProjectId(project).SafeBuild()
	if err != nil {
		t.Fatal(err)
	}
	hc, err := vpcv3.VpcClientBuilder().
		WithEndpoints([]string{realEndpoint}).
		WithCredential(cred).
		WithHttpConfig(httpConfigAt(emulatorAddr)).
		SafeBuild()
	if err != nil {
		t.Fatalf("building VPC v3 client: %v", err)
	}
	return vpcv3.NewVpcClient(hc)
}

// dbNetwork creates the VPC, subnet and security group a database lives
// in, and returns their IDs and a function that deletes them.
func dbNetwork(t *testing.T, name, cidr string) (vpcID, subnetID, groupID string, teardown func()) {
	t.Helper()
	return dbNetworkIn(t, newV2(t, realEndpoint), newV3(t), name, cidr)
}

// dbNetworkIn creates the VPC, subnet and security group using the given VPC clients.
func dbNetworkIn(t *testing.T, net2 *vpcv2.VpcClient, net3 *vpcv3.VpcClient, name, cidr string) (vpcID, subnetID, groupID string, teardown func()) {
	t.Helper()
	vc, err := net2.CreateVpc(&v2.CreateVpcRequest{Body: &v2.CreateVpcRequestBody{Vpc: &v2.CreateVpcOption{Name: ptr(name), Cidr: ptr("10.30.0.0/16")}}})
	if err != nil {
		t.Fatalf("CreateVpc: %v", err)
	}
	vpcID = vc.Vpc.Id
	eventually(t, "the VPC to become OK", func() bool {
		s, err := net2.ShowVpc(&v2.ShowVpcRequest{VpcId: vpcID})
		return err == nil && s.Vpc.Status.Value() == "OK"
	})
	sc, err := net2.CreateSubnet(&v2.CreateSubnetRequest{Body: &v2.CreateSubnetRequestBody{Subnet: &v2.CreateSubnetOption{
		Name: name, Cidr: cidr, GatewayIp: cidr[:len(cidr)-4] + "1", VpcId: vpcID,
	}}})
	if err != nil {
		t.Fatalf("CreateSubnet: %v", err)
	}
	subnetID = sc.Subnet.Id
	eventually(t, "the subnet to become ACTIVE", func() bool {
		s, err := net2.ShowSubnet(&v2.ShowSubnetRequest{SubnetId: subnetID})
		return err == nil && s.Subnet.Status.Value() == "ACTIVE"
	})
	gc, err := net3.CreateSecurityGroup(&v3.CreateSecurityGroupRequest{Body: &v3.CreateSecurityGroupRequestBody{
		SecurityGroup: &v3.CreateSecurityGroupOption{Name: name},
	}})
	if err != nil {
		t.Fatalf("CreateSecurityGroup: %v", err)
	}
	groupID = gc.SecurityGroup.Id
	return vpcID, subnetID, groupID, func() {
		t.Helper()
		if _, err := net3.DeleteSecurityGroup(&v3.DeleteSecurityGroupRequest{SecurityGroupId: groupID}); err != nil {
			t.Errorf("DeleteSecurityGroup: %v", err)
		}
		if _, err := net2.DeleteSubnet(&v2.DeleteSubnetRequest{VpcId: vpcID, SubnetId: subnetID}); err != nil {
			t.Errorf("DeleteSubnet: %v", err)
		}
		if _, err := net2.DeleteVpc(&v2.DeleteVpcRequest{VpcId: vpcID}); err != nil {
			t.Errorf("DeleteVpc: %v", err)
		}
	}
}

// waitRDSJob waits for an RDS job to finish and requires it to succeed.
func waitRDSJob(t *testing.T, c *rdsv3.RdsClient, what, jobID string) {
	t.Helper()
	eventually(t, what+" to finish", func() bool {
		res, err := c.ListJobInfo(&rds.ListJobInfoRequest{Id: jobID})
		if err != nil {
			t.Fatalf("ListJobInfo: %v", err)
		}
		switch res.Job.Status.Value() {
		case "Failed":
			t.Fatalf("%s failed: %v", what, res.Job.FailReason)
		case "Completed":
			return true
		}
		return false
	})
}

// TestRDSInstances creates, finds and deletes MySQL and PostgreSQL
// instances through the official SDK, inside a network made with the
// VPC SDK.
func TestRDSInstances(t *testing.T) {
	c := newRDS(t)
	vpcID, subnetID, groupID, teardown := dbNetwork(t, "rds-sdk", "10.30.1.0/24")

	// Discover what can be created.
	stores, err := c.ListDatastores(&rds.ListDatastoresRequest{DatabaseName: rds.GetListDatastoresRequestDatabaseNameEnum().MY_SQL})
	if err != nil || stores.DataStores == nil || len(*stores.DataStores) != 2 || (*stores.DataStores)[1].Name != "8.0" {
		t.Fatalf("ListDatastores = %+v, %v", stores, err)
	}
	flavors, err := c.ListFlavors(&rds.ListFlavorsRequest{
		DatabaseName: rds.GetListFlavorsRequestDatabaseNameEnum().POSTGRE_SQL, VersionName: ptr("16"),
	})
	if err != nil || flavors.Flavors == nil || len(*flavors.Flavors) != 12 {
		t.Fatalf("ListFlavors = %+v, %v", flavors, err)
	}
	var haSpec string
	for _, f := range *flavors.Flavors {
		if f.InstanceMode == "ha" && f.Vcpus == "2" && f.Ram == 4 {
			haSpec = f.SpecCode
		}
	}
	if haSpec != "rds.pg.n1.large.2.ha" {
		t.Fatalf("no 2 vCPU / 4 GB HA PostgreSQL flavor (found %q)", haSpec)
	}

	create := func(body rds.InstanceRequest) (string, string) {
		t.Helper()
		res, err := c.CreateInstance(&rds.CreateInstanceRequest{Body: &body})
		if err != nil {
			t.Fatalf("CreateInstance(%s): %v", body.Name, err)
		}
		if res.HttpStatusCode != 202 || res.Instance == nil || res.Instance.Id == nil || res.JobId == nil ||
			res.Instance.Status == nil || *res.Instance.Status != "BUILD" {
			t.Fatalf("CreateInstance(%s) = %+v", body.Name, res)
		}
		return *res.Instance.Id, *res.JobId
	}
	base := func(name string) rds.InstanceRequest {
		return rds.InstanceRequest{
			Name: name, Region: region, VpcId: vpcID, SubnetId: subnetID, SecurityGroupId: groupID,
			Password: ptr("Weistack@2026"),
		}
	}

	mysql := base("sdk-mysql")
	mysql.Datastore = &rds.Datastore{Type: rds.GetDatastoreTypeEnum().MY_SQL, Version: "8.0"}
	mysql.FlavorRef = "rds.mysql.n1.large.2"
	mysql.Volume = &rds.Volume{Type: rds.GetVolumeTypeEnum().CLOUDSSD, Size: 40}
	mysql.AvailabilityZone = region + "a"
	mysql.BackupStrategy = &rds.BackupStrategy{StartTime: "08:15-09:15", KeepDays: ptr(int32(3))}
	mysql.Tags = &[]rds.TagWithKeyValue{{Key: "app", Value: "shop"}}
	mysqlID, mysqlJob := create(mysql)

	pg := base("sdk-pg")
	pg.Datastore = &rds.Datastore{Type: rds.GetDatastoreTypeEnum().POSTGRE_SQL, Version: "16"}
	pg.FlavorRef = haSpec
	pg.Ha = &rds.Ha{Mode: rds.GetHaModeEnum().HA, ReplicationMode: rds.GetHaReplicationModeEnum().SYNC}
	pg.Volume = &rds.Volume{Type: rds.GetVolumeTypeEnum().ESSD, Size: 100}
	pg.AvailabilityZone = region + "a," + region + "b"
	pgID, pgJob := create(pg)

	waitRDSJob(t, c, "the MySQL creation", mysqlJob)
	waitRDSJob(t, c, "the PostgreSQL creation", pgJob)

	// Find them the way the API intends: list with a filter.
	list, err := c.ListInstances(&rds.ListInstancesRequest{Id: &mysqlID})
	if err != nil || list.TotalCount == nil || *list.TotalCount != 1 {
		t.Fatalf("ListInstances(id) = %+v, %v", list, err)
	}
	m := (*list.Instances)[0]
	if m.Status != "ACTIVE" || m.Port != 3306 || m.Type != "Single" || len(m.PrivateIps) != 1 || m.Datastore.Version != "8.0" ||
		m.BackupStrategy.KeepDays != 3 || m.Volume.Size != 40 || len(m.Nodes) != 1 || m.DbUserName != "root" ||
		len(m.Tags) != 1 || m.Tags[0].Value != "shop" {
		t.Errorf("MySQL instance = %+v", m)
	}
	pgType := rds.GetListInstancesRequestDatastoreTypeEnum().POSTGRE_SQL
	list, err = c.ListInstances(&rds.ListInstancesRequest{DatastoreType: &pgType})
	if err != nil || len(*list.Instances) != 1 {
		t.Fatalf("ListInstances(PostgreSQL) = %+v, %v", list, err)
	}
	p := (*list.Instances)[0]
	if p.Id != pgID || p.Type != "Ha" || p.Port != 5432 || p.Ha == nil || p.Ha.ReplicationMode.Value() != "sync" || len(p.Nodes) != 2 {
		t.Errorf("PostgreSQL instance = %+v", p)
	}
	if m.PrivateIps[0] == p.PrivateIps[0] {
		t.Errorf("two instances share the address %s", m.PrivateIps[0])
	}

	// Errors as the SDK decodes them.
	dup := base("sdk-mysql")
	dup.Datastore, dup.FlavorRef, dup.Volume, dup.AvailabilityZone = mysql.Datastore, mysql.FlavorRef, mysql.Volume, mysql.AvailabilityZone
	_, err = c.CreateInstance(&rds.CreateInstanceRequest{Body: &dup})
	wantError(t, err, 409, "DBS.200022")
	weak := base("sdk-weak")
	weak.Datastore, weak.FlavorRef, weak.Volume, weak.AvailabilityZone = mysql.Datastore, mysql.FlavorRef, mysql.Volume, mysql.AvailabilityZone
	weak.Password = ptr("password")
	_, err = c.CreateInstance(&rds.CreateInstanceRequest{Body: &weak})
	wantError(t, err, 400, "DBS.200052")
	elsewhere := base("sdk-elsewhere")
	elsewhere.Datastore, elsewhere.FlavorRef, elsewhere.Volume, elsewhere.AvailabilityZone = mysql.Datastore, mysql.FlavorRef, mysql.Volume, mysql.AvailabilityZone
	elsewhere.SubnetId = unknownID
	_, err = c.CreateInstance(&rds.CreateInstanceRequest{Body: &elsewhere})
	wantError(t, err, 404, "DBS.200501")
	_, err = c.DeleteInstance(&rds.DeleteInstanceRequest{InstanceId: "00000000000000000000000000000000in01"})
	wantError(t, err, 404, "DBS.200002")

	// Teardown. The subnet cannot go while a database holds an address.
	net2 := newV2(t, realEndpoint)
	_, err = net2.DeleteSubnet(&v2.DeleteSubnetRequest{VpcId: vpcID, SubnetId: subnetID})
	wantError(t, err, 500, "VPC.0208")
	for _, id := range []string{mysqlID, pgID} {
		res, err := c.DeleteInstance(&rds.DeleteInstanceRequest{InstanceId: id})
		if err != nil || res.JobId == nil {
			t.Fatalf("DeleteInstance: %+v, %v", res, err)
		}
		waitRDSJob(t, c, "the deletion", *res.JobId)
	}
	if left, err := c.ListInstances(&rds.ListInstancesRequest{}); err != nil || *left.TotalCount != 0 {
		t.Fatalf("instances left after deletion: %+v, %v", left, err)
	}
	teardown()
}

// TestRDSScenario is end-to-end scenario 4 of the plan through the
// official SDK: create a MySQL instance in a subnet, wait for ACTIVE,
// resize it, scale its storage, reboot it, back it up, and delete it.
func TestRDSScenario(t *testing.T) {
	c := newRDS(t)
	vpcID, subnetID, groupID, teardown := dbNetwork(t, "rds-scenario", "10.30.2.0/24")

	body := rds.InstanceRequest{
		Name: "scenario-mysql", Region: region, VpcId: vpcID, SubnetId: subnetID, SecurityGroupId: groupID,
		Datastore:        &rds.Datastore{Type: rds.GetDatastoreTypeEnum().MY_SQL, Version: "8.0"},
		FlavorRef:        "rds.mysql.n1.large.2",
		Volume:           &rds.Volume{Type: rds.GetVolumeTypeEnum().CLOUDSSD, Size: 40},
		AvailabilityZone: region + "a",
		Password:         ptr("Weistack@2026"),
	}
	created, err := c.CreateInstance(&rds.CreateInstanceRequest{Body: &body})
	if err != nil {
		t.Fatalf("CreateInstance: %v", err)
	}
	id := *created.Instance.Id
	waitRDSJob(t, c, "the creation", *created.JobId)

	show := func() rds.InstanceResponse {
		t.Helper()
		res, err := c.ListInstances(&rds.ListInstancesRequest{Id: &id})
		if err != nil || res.Instances == nil || len(*res.Instances) != 1 {
			t.Fatalf("ListInstances(id) = %+v, %v", res, err)
		}
		return (*res.Instances)[0]
	}
	if got := show(); got.Status != "ACTIVE" {
		t.Fatalf("after creation: %s", got.Status)
	}

	// Resize.
	resized, err := c.StartResizeFlavorAction(&rds.StartResizeFlavorActionRequest{InstanceId: id, Body: &rds.ResizeFlavorRequest{
		ResizeFlavor: &rds.ResizeFlavorObject{SpecCode: "rds.mysql.n1.xlarge.4"},
	}})
	if err != nil || resized.JobId == nil {
		t.Fatalf("StartResizeFlavorAction: %+v, %v", resized, err)
	}
	if got := show(); got.Status != "MODIFYING" {
		t.Errorf("during resize: %s", got.Status)
	}
	waitRDSJob(t, c, "the resize", *resized.JobId)
	if got := show(); got.FlavorRef != "rds.mysql.n1.xlarge.4" || got.Cpu == nil || *got.Cpu != "4" || got.Status != "ACTIVE" {
		t.Errorf("after resize: %s, %v vCPUs, %s", got.FlavorRef, got.Cpu, got.Status)
	}

	// Storage.
	grown, err := c.StartInstanceEnlargeVolumeAction(&rds.StartInstanceEnlargeVolumeActionRequest{InstanceId: id, Body: &rds.EnlargeVolumeRequestBody{
		EnlargeVolume: &rds.EnlargeVolumeObject{Size: 100},
	}})
	if err != nil || grown.JobId == nil {
		t.Fatalf("StartInstanceEnlargeVolumeAction: %+v, %v", grown, err)
	}
	waitRDSJob(t, c, "the storage scaling", *grown.JobId)
	if got := show(); got.Volume.Size != 100 {
		t.Errorf("storage after scaling: %d GB", got.Volume.Size)
	}
	_, err = c.StartInstanceEnlargeVolumeAction(&rds.StartInstanceEnlargeVolumeActionRequest{InstanceId: id, Body: &rds.EnlargeVolumeRequestBody{
		EnlargeVolume: &rds.EnlargeVolumeObject{Size: 60},
	}})
	wantError(t, err, 400, "DBS.200306")

	// Reboot.
	rebooted, err := c.StartInstanceRestartAction(&rds.StartInstanceRestartActionRequest{InstanceId: id, Body: &rds.InstanceRestartRequsetBody{
		Restart: &rds.RestartConfiguration{},
	}})
	if err != nil || rebooted.JobId == nil {
		t.Fatalf("StartInstanceRestartAction: %+v, %v", rebooted, err)
	}
	if got := show(); got.Status != "REBOOTING" {
		t.Errorf("during reboot: %s", got.Status)
	}
	// Nothing else can start meanwhile.
	_, err = c.StartInstanceRestartAction(&rds.StartInstanceRestartActionRequest{InstanceId: id, Body: &rds.InstanceRestartRequsetBody{Restart: &rds.RestartConfiguration{}}})
	wantError(t, err, 409, "DBS.200011")
	waitRDSJob(t, c, "the reboot", *rebooted.JobId)

	// Backup.
	backup, err := c.CreateManualBackup(&rds.CreateManualBackupRequest{Body: &rds.CreateManualBackupRequestBody{
		InstanceId: id, Name: "scenario-backup", Description: ptr("taken by the SDK suite"),
	}})
	if err != nil || backup.Backup == nil || backup.Backup.Status.Value() != "BUILDING" {
		t.Fatalf("CreateManualBackup = %+v, %v", backup, err)
	}
	backupID := backup.Backup.Id
	eventually(t, "the backup to complete", func() bool {
		res, err := c.ListBackups(&rds.ListBackupsRequest{InstanceId: id, BackupId: &backupID})
		if err != nil {
			t.Fatalf("ListBackups: %v", err)
		}
		return len(*res.Backups) == 1 && (*res.Backups)[0].Status.Value() == "COMPLETED"
	})
	if got := show(); got.Status != "ACTIVE" {
		t.Errorf("after the backup: %s", got.Status)
	}

	// Delete. The manual backup is kept, as in the real service.
	del, err := c.DeleteInstance(&rds.DeleteInstanceRequest{InstanceId: id})
	if err != nil || del.JobId == nil {
		t.Fatalf("DeleteInstance: %+v, %v", del, err)
	}
	waitRDSJob(t, c, "the deletion", *del.JobId)
	kept, err := c.ListBackups(&rds.ListBackupsRequest{InstanceId: id})
	if err != nil || kept.TotalCount == nil || *kept.TotalCount != 1 {
		t.Fatalf("backups after deleting the instance = %+v, %v", kept, err)
	}
	if _, err := c.DeleteManualBackup(&rds.DeleteManualBackupRequest{BackupId: backupID}); err != nil {
		t.Fatalf("DeleteManualBackup: %v", err)
	}
	_, err = c.DeleteManualBackup(&rds.DeleteManualBackupRequest{BackupId: backupID})
	wantError(t, err, 404, "DBS.201010")
	teardown()
}

// TestRDSTags exercises RDS instance tag operations (BatchTagAddAction,
// ListInstanceTags, ListProjectTags, ListInstances tag filtering,
// BatchTagDelAction, validation and not-found errors) and, under
// WEISTACK_SDK_IAM=enforce, verifies read-only access and deferred
// authorization on create vs delete tag actions.
func TestRDSTags(t *testing.T) {
	t.Parallel()
	suffix := strings.ToLower(rand.Text()[:6])

	acct := addAccount(t, "sdk-rds-tags-"+suffix)
	c := rdsIn(t, acct.AK, acct.SK, acct.ProjectID)
	net2 := vpcIn(t, acct.AK, acct.SK, acct.ProjectID)
	net3 := vpcV3In(t, acct.AK, acct.SK, acct.ProjectID)

	vpcID, subnetID, groupID, teardown := dbNetworkIn(t, net2, net3, "rds-tags-"+suffix, "10.30.3.0/24")
	t.Cleanup(teardown)

	createInstance := func(name string, tags []rds.TagWithKeyValue) string {
		t.Helper()
		body := rds.InstanceRequest{
			Name:             name,
			Region:           region,
			VpcId:            vpcID,
			SubnetId:         subnetID,
			SecurityGroupId:  groupID,
			Datastore:        &rds.Datastore{Type: rds.GetDatastoreTypeEnum().MY_SQL, Version: "8.0"},
			FlavorRef:        "rds.mysql.n1.large.2",
			Volume:           &rds.Volume{Type: rds.GetVolumeTypeEnum().CLOUDSSD, Size: 40},
			AvailabilityZone: region + "a",
			Password:         ptr("Weistack@2026"),
		}
		if len(tags) > 0 {
			body.Tags = &tags
		}
		created, err := c.CreateInstance(&rds.CreateInstanceRequest{Body: &body})
		if err != nil || created.Instance == nil || created.Instance.Id == nil || created.JobId == nil {
			t.Fatalf("CreateInstance(%s): %+v, %v", name, created, err)
		}
		id := *created.Instance.Id
		t.Cleanup(func() {
			del, err := c.DeleteInstance(&rds.DeleteInstanceRequest{InstanceId: id})
			if err != nil || del.JobId == nil {
				t.Errorf("DeleteInstance(%s): %+v, %v", name, del, err)
				return
			}
			waitRDSJob(t, c, "deleting "+name, *del.JobId)
		})
		waitRDSJob(t, c, "creating "+name, *created.JobId)
		return id
	}

	idA := createInstance("sdk-tags-a-"+suffix, []rds.TagWithKeyValue{{Key: "init", Value: "v1"}})
	idB := createInstance("sdk-tags-b-"+suffix, nil)

	// 1. ListInstanceTags returns the initial create-time tag on A and an empty slice on B.
	initA, err := c.ListInstanceTags(&rds.ListInstanceTagsRequest{InstanceId: idA})
	if err != nil || initA.HttpStatusCode != http.StatusOK || initA.Tags == nil ||
		len(*initA.Tags) != 1 || (*initA.Tags)[0].Key != "init" || (*initA.Tags)[0].Value != "v1" || (*initA.Tags)[0].TagType != "user" {
		t.Fatalf("ListInstanceTags(A initial) = %+v, %v", initA, err)
	}
	initB, err := c.ListInstanceTags(&rds.ListInstanceTagsRequest{InstanceId: idB})
	if err != nil || initB.HttpStatusCode != http.StatusOK || initB.Tags == nil || len(*initB.Tags) != 0 {
		t.Fatalf("ListInstanceTags(B initial) = %+v, %v", initB, err)
	}

	// 2. BatchTagAddAction adds tags and overwrites an existing key on A, and tags B.
	addA, err := c.BatchTagAddAction(&rds.BatchTagAddActionRequest{
		InstanceId: idA,
		Body: &rds.BatchTagActionAddRequestBody{
			Action: "create",
			Tags: []rds.TagWithKeyValue{
				{Key: "init", Value: "v2"},
				{Key: "env", Value: "prod"},
				{Key: "team", Value: "core"},
			},
		},
	})
	if err != nil || addA.HttpStatusCode != http.StatusOK {
		t.Fatalf("BatchTagAddAction(A) = %+v, %v", addA, err)
	}
	addB, err := c.BatchTagAddAction(&rds.BatchTagAddActionRequest{
		InstanceId: idB,
		Body: &rds.BatchTagActionAddRequestBody{
			Action: "create",
			Tags: []rds.TagWithKeyValue{
				{Key: "env", Value: "staging"},
				{Key: "team", Value: "core"},
				{Key: "tier", Value: "1"},
			},
		},
	})
	if err != nil || addB.HttpStatusCode != http.StatusOK {
		t.Fatalf("BatchTagAddAction(B) = %+v, %v", addB, err)
	}

	// 3. ListInstanceTags confirms overwrite and new tags on A.
	tagsA, err := c.ListInstanceTags(&rds.ListInstanceTagsRequest{InstanceId: idA})
	if err != nil || tagsA.HttpStatusCode != http.StatusOK || tagsA.Tags == nil || len(*tagsA.Tags) != 3 {
		t.Fatalf("ListInstanceTags(A after add) = %+v, %v", tagsA, err)
	}
	gotA := make(map[string]string, len(*tagsA.Tags))
	for _, tg := range *tagsA.Tags {
		if tg.TagType != "user" {
			t.Fatalf("ListInstanceTags(A after add) tag %q tag_type = %q, want %q", tg.Key, tg.TagType, "user")
		}
		gotA[tg.Key] = tg.Value
	}
	if gotA["init"] != "v2" || gotA["env"] != "prod" || gotA["team"] != "core" {
		t.Fatalf("ListInstanceTags(A after add) = %+v, want init=v2, env=prod, team=core", gotA)
	}

	// 4. ListProjectTags aggregates across instances with sorted keys and distinct values.
	projTags, err := c.ListProjectTags(&rds.ListProjectTagsRequest{})
	if err != nil || projTags.HttpStatusCode != http.StatusOK || projTags.Tags == nil {
		t.Fatalf("ListProjectTags = %+v, %v", projTags, err)
	}
	gotKeys := make([]string, 0, len(*projTags.Tags))
	gotProj := make(map[string][]string, len(*projTags.Tags))
	for _, pt := range *projTags.Tags {
		gotKeys = append(gotKeys, pt.Key)
		gotProj[pt.Key] = pt.Values
	}
	if !slices.Equal(gotKeys, []string{"env", "init", "team", "tier"}) {
		t.Fatalf("ListProjectTags keys = %v, want [env init team tier]", gotKeys)
	}
	if !slices.Equal(gotProj["env"], []string{"prod", "staging"}) ||
		!slices.Equal(gotProj["init"], []string{"v2"}) ||
		!slices.Equal(gotProj["team"], []string{"core"}) ||
		!slices.Equal(gotProj["tier"], []string{"1"}) {
		t.Fatalf("ListProjectTags values = %+v", gotProj)
	}

	// 5. ListInstances with Tags filter returns only matching instances.
	byEnv, err := c.ListInstances(&rds.ListInstancesRequest{Tags: ptr("env=prod")})
	if err != nil || byEnv.TotalCount == nil || *byEnv.TotalCount != 1 ||
		byEnv.Instances == nil || len(*byEnv.Instances) != 1 || (*byEnv.Instances)[0].Id != idA {
		t.Fatalf("ListInstances(tags=env=prod) = %+v, %v", byEnv, err)
	}
	byTeam, err := c.ListInstances(&rds.ListInstancesRequest{Tags: ptr("team=core")})
	if err != nil || byTeam.TotalCount == nil || *byTeam.TotalCount != 2 {
		t.Fatalf("ListInstances(tags=team=core) = %+v, %v", byTeam, err)
	}

	// 6. BatchTagDelAction deletes existing keys and ignores absent keys; ListInstanceTags confirms.
	delA, err := c.BatchTagDelAction(&rds.BatchTagDelActionRequest{
		InstanceId: idA,
		Body: &rds.BatchTagActionDelRequestBody{
			Action: "delete",
			Tags: []rds.TagDelWithKeyValue{
				{Key: "init"},
				{Key: "team", Value: ptr("core")},
				{Key: "absent"},
			},
		},
	})
	if err != nil || delA.HttpStatusCode != http.StatusOK {
		t.Fatalf("BatchTagDelAction(A) = %+v, %v", delA, err)
	}
	afterDelA, err := c.ListInstanceTags(&rds.ListInstanceTagsRequest{InstanceId: idA})
	if err != nil || afterDelA.HttpStatusCode != http.StatusOK || afterDelA.Tags == nil ||
		len(*afterDelA.Tags) != 1 || (*afterDelA.Tags)[0].Key != "env" || (*afterDelA.Tags)[0].Value != "prod" || (*afterDelA.Tags)[0].TagType != "user" {
		t.Fatalf("ListInstanceTags(A after delete) = %+v, %v", afterDelA, err)
	}

	// 7. Validation and not-found errors.
	_, err = c.BatchTagAddAction(&rds.BatchTagAddActionRequest{
		InstanceId: idA,
		Body: &rds.BatchTagActionAddRequestBody{
			Action: "create",
			Tags:   []rds.TagWithKeyValue{{Key: "_sys_reserved", Value: "x"}},
		},
	})
	wantError(t, err, http.StatusBadRequest, "DBS.200001")

	_, err = c.BatchTagAddAction(&rds.BatchTagAddActionRequest{
		InstanceId: idA,
		Body: &rds.BatchTagActionAddRequestBody{
			Action: "create",
			Tags:   []rds.TagWithKeyValue{},
		},
	})
	wantError(t, err, http.StatusBadRequest, "DBS.200001")

	const missingID = "00000000000000000000000000000000in01"
	_, err = c.ListInstanceTags(&rds.ListInstanceTagsRequest{InstanceId: missingID})
	wantError(t, err, http.StatusNotFound, "DBS.200002")

	_, err = c.BatchTagAddAction(&rds.BatchTagAddActionRequest{
		InstanceId: missingID,
		Body: &rds.BatchTagActionAddRequestBody{
			Action: "create",
			Tags:   []rds.TagWithKeyValue{{Key: "k", Value: "v"}},
		},
	})
	wantError(t, err, http.StatusNotFound, "DBS.200002")

	_, err = c.BatchTagDelAction(&rds.BatchTagDelActionRequest{
		InstanceId: missingID,
		Body: &rds.BatchTagActionDelRequestBody{
			Action: "delete",
			Tags:   []rds.TagDelWithKeyValue{{Key: "k"}},
		},
	})
	wantError(t, err, http.StatusNotFound, "DBS.200002")

	// 8. Under enforce mode, a readonly user can read tags and list instances,
	// and is denied both BatchTagAddAction (rds:instance:createTag) and
	// BatchTagDelAction (rds:instance:deleteTag) with 403.
	if !enforcing {
		return
	}

	_, acctIAM5 := iamClientsAs(t, acct.AK, acct.SK)
	acctSTS := stsIn(t, acct.AK, acct.SK, acct.ProjectID)

	u, err := acctIAM5.CreateUserV5(&v5.CreateUserV5Request{
		Body: &v5.CreateUserReqBody{
			Name:    "sdk-rds-reader-" + suffix,
			Enabled: true,
		},
	})
	if err != nil {
		t.Fatalf("CreateUserV5: %v", err)
	}
	uid := u.User.UserId
	t.Cleanup(func() {
		_, _ = acctIAM5.DeleteUserV5(&v5.DeleteUserV5Request{UserId: uid})
	})

	akResp, err := acctIAM5.CreateAccessKeyV5(&v5.CreateAccessKeyV5Request{UserId: uid})
	if err != nil {
		t.Fatalf("CreateAccessKeyV5: %v", err)
	}

	const readonlyPolicy = `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["rds:instance:get","rds:tag:list","rds:instance:listAll"]}]}`
	pol, err := acctIAM5.CreatePolicyV5(&v5.CreatePolicyV5Request{
		Body: &v5.CreatePolicyReqBody{
			PolicyName:     "sdk-rds-tag-reader-" + suffix,
			PolicyDocument: readonlyPolicy,
		},
	})
	if err != nil {
		t.Fatalf("CreatePolicyV5: %v", err)
	}
	pid := pol.Policy.PolicyId
	t.Cleanup(func() {
		_, _ = acctIAM5.DeletePolicyV5(&v5.DeletePolicyV5Request{PolicyId: pid})
	})

	if _, err := acctIAM5.AttachUserPolicyV5(&v5.AttachUserPolicyV5Request{
		PolicyId: pid,
		Body:     &v5.AttachUserPolicyReqBody{UserId: uid},
	}); err != nil {
		t.Fatalf("AttachUserPolicyV5: %v", err)
	}
	t.Cleanup(func() {
		_, _ = acctIAM5.DetachUserPolicyV5(&v5.DetachUserPolicyV5Request{
			PolicyId: pid,
			Body:     &v5.DetachUserPolicyReqBody{UserId: uid},
		})
	})

	reader := rdsIn(t, akResp.AccessKey.AccessKeyId, akResp.AccessKey.SecretAccessKey, acct.ProjectID)

	if rTags, err := reader.ListInstanceTags(&rds.ListInstanceTagsRequest{InstanceId: idA}); err != nil ||
		rTags.HttpStatusCode != http.StatusOK || rTags.Tags == nil || len(*rTags.Tags) != 1 {
		t.Fatalf("reader ListInstanceTags = %+v, %v", rTags, err)
	}
	if rProj, err := reader.ListProjectTags(&rds.ListProjectTagsRequest{}); err != nil ||
		rProj.HttpStatusCode != http.StatusOK || rProj.Tags == nil || len(*rProj.Tags) == 0 {
		t.Fatalf("reader ListProjectTags = %+v, %v", rProj, err)
	}
	if rList, err := reader.ListInstances(&rds.ListInstancesRequest{Tags: ptr("env=prod")}); err != nil ||
		rList.HttpStatusCode != http.StatusOK || rList.TotalCount == nil || *rList.TotalCount != 1 {
		t.Fatalf("reader ListInstances(tags=env=prod) = %+v, %v", rList, err)
	}

	_, err = reader.BatchTagAddAction(&rds.BatchTagAddActionRequest{
		InstanceId: idA,
		Body: &rds.BatchTagActionAddRequestBody{
			Action: "create",
			Tags:   []rds.TagWithKeyValue{{Key: "denied", Value: "1"}},
		},
	})
	addEncoded := denialOf(t, err, "WeiStack.0403")
	addDecoded, err := acctSTS.DecodeAuthorizationMessage(&sts.DecodeAuthorizationMessageRequest{
		Body: &sts.DecodeAuthorizationMessageReq{EncodedMessage: addEncoded},
	})
	if err != nil || addDecoded.DecodedMessage == nil || !strings.Contains(*addDecoded.DecodedMessage, `"rds:instance:createTag"`) {
		t.Fatalf("decoded BatchTagAddAction denial = %+v, %v", addDecoded, err)
	}

	_, err = reader.BatchTagDelAction(&rds.BatchTagDelActionRequest{
		InstanceId: idA,
		Body: &rds.BatchTagActionDelRequestBody{
			Action: "delete",
			Tags:   []rds.TagDelWithKeyValue{{Key: "env"}},
		},
	})
	delEncoded := denialOf(t, err, "WeiStack.0403")
	delDecoded, err := acctSTS.DecodeAuthorizationMessage(&sts.DecodeAuthorizationMessageRequest{
		Body: &sts.DecodeAuthorizationMessageReq{EncodedMessage: delEncoded},
	})
	if err != nil || delDecoded.DecodedMessage == nil || !strings.Contains(*delDecoded.DecodedMessage, `"rds:instance:deleteTag"`) {
		t.Fatalf("decoded BatchTagDelAction denial = %+v, %v", delDecoded, err)
	}
}
