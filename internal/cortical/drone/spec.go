package drone

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"

	"google.golang.org/protobuf/proto"

	"github.com/corvad/warpstack/internal/cortical/config"
	warpstackv1 "github.com/corvad/warpstack/proto/warpstack/v1"
)

const (
	labelManaged = "warpstack.managed"
	labelJob     = "warpstack.job"
	labelSpec    = "warpstack.spec"
	labelImage   = "warpstack.image"
	pidsLimit    = "256"
	prefix       = "ws-"
)

const (
	FilesDir   = "/var/lib/warpstack/jobs"
	HostDomain = "mesh.internal"
)

type File struct {
	Path    string
	Content string
}

type Workload struct {
	Name    string
	Job     string
	Hash    string
	Args    []string
	Env     []string
	Files   []File
	Policy  warpstackv1.RestartPolicy
	Health  *warpstackv1.HealthCheck
	Address netip.Addr
}

func ContainerName(job, container string) string {
	return prefix + job + "-" + container
}

func volumeName(job, source string) string {
	return prefix + job + "-" + source
}

func protocol(p warpstackv1.Protocol) string {
	if p == warpstackv1.Protocol_PROTOCOL_UDP {
		return "udp"
	}
	return "tcp"
}

func Plan(node *warpstackv1.NodeConfig, secrets map[string]string) ([]Workload, error) {
	jobs := node.GetJobs()
	if len(jobs) == 0 {
		return nil, nil
	}
	address, err := netip.ParseAddr(node.GetMesh().GetAddress())
	if err != nil {
		return nil, fmt.Errorf("jobs need the mesh address of this node: %w", err)
	}
	hosts := []string{HostDomain + ":" + address.String()}
	for _, e := range node.GetJobEndpoints() {
		if len(e.GetAddresses()) > 0 {
			hosts = append(hosts, e.GetJobId()+"."+HostDomain+":"+e.GetAddresses()[0])
		}
	}
	var out []Workload
	for _, job := range jobs {
		for _, c := range job.GetSpec().GetContainers() {
			w := Workload{
				Name:    ContainerName(job.GetId(), c.GetName()),
				Job:     job.GetId(),
				Policy:  job.GetSpec().GetRestartPolicy(),
				Address: address,
			}
			if c.HasHealth() {
				w.Health = c.GetHealth()
			}
			memory := c.GetResources().GetMemBytes()
			if memory == 0 {
				memory = config.DefaultJobMemory
			}
			cpu := c.GetResources().GetCpuMilli()
			if cpu == 0 {
				cpu = config.DefaultJobCPUMilli
			}
			h := sha256.New()
			spec, err := proto.MarshalOptions{Deterministic: true}.Marshal(c)
			if err != nil {
				return nil, err
			}
			fmt.Fprintf(h, "%s\n%s\n%s\n%d\n%s\n%s\n", w.Name, address, node.GetContainers().GetGvisorRelease(), job.GetSpec().GetRestartPolicy(), networkConf, strings.Join(hosts, " "))
			h.Write(spec)

			args := []string{
				"--cgroup-manager", "cgroupfs",
				"run", "--detach", "--name", w.Name,
				"--runtime", Runtime,
				"--network", Network,
				"--pull", "missing",
				"--restart", "no",
				"--security-opt", "no-new-privileges",
				"--memory", strconv.FormatUint(memory, 10),
				"--cpus", strconv.FormatFloat(float64(cpu)/1000, 'f', 3, 64),
				"--pids-limit", pidsLimit,
				"--log-opt", "max-size=10m",
				"--log-opt", "max-file=3",
				"--label", labelManaged + "=true",
				"--label", labelJob + "=" + job.GetId(),
				"--label", labelImage + "=" + c.GetImage(),
			}
			for _, p := range c.GetPorts() {
				args = append(args, "--publish", fmt.Sprintf("[%s]:%d:%d/%s", address, p.GetPort(), p.GetPort(), protocol(p.GetProtocol())))
			}
			for _, m := range c.GetMounts() {
				mount := volumeName(job.GetId(), m.GetSource()) + ":" + m.GetTarget()
				if m.GetReadOnly() {
					mount += ":ro"
				}
				args = append(args, "--volume", mount)
			}
			for i, f := range c.GetFiles() {
				host := filepath.Join(FilesDir, w.Name, strconv.Itoa(i)+"-"+filepath.Base(f.GetPath()))
				w.Files = append(w.Files, File{Path: host, Content: f.GetContent()})
				args = append(args, "--volume", host+":"+f.GetPath()+":ro")
			}
			for _, host := range hosts {
				args = append(args, "--add-host", host)
			}
			for _, e := range c.GetEnv() {
				if !e.HasSecretRef() {
					args = append(args, "--env", e.GetName()+"="+e.GetLiteral())
					continue
				}
				value, ok := secrets[e.GetSecretRef()]
				if !ok {
					return nil, fmt.Errorf("job %s container %s: secret %q is not in the secrets", job.GetId(), c.GetName(), e.GetSecretRef())
				}
				args = append(args, "--env", e.GetName())
				w.Env = append(w.Env, e.GetName()+"="+value)
				fmt.Fprintf(h, "\n%s=%x", e.GetName(), sha256.Sum256([]byte(value)))
			}
			w.Hash = hex.EncodeToString(h.Sum(nil))[:32]
			args = append(args, "--label", labelSpec+"="+w.Hash, c.GetImage())
			w.Args = append(args, c.GetArgs()...)
			out = append(out, w)
		}
	}
	return out, nil
}
