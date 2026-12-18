package istio

import (
	"context"
	"fmt"

	"github.com/navikt/union-operator/internal/allowlist"
	istionetworkingmodels "istio.io/api/networking/v1beta1"
	istionetworking "istio.io/client-go/pkg/apis/networking/v1beta1"
	v1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
)

func (r *Reconciler) serviceEntryExists(ctx context.Context, hostLabel string) (bool, error) {
	log := logf.FromContext(ctx)
	seList := &istionetworking.ServiceEntryList{}
	err := r.List(ctx, seList, inEgressNamespace(), matchingHostLabel(hostLabel))
	if err != nil {
		log.Error(err, fmt.Sprintf("Failed to list ServiceEntries in %s namespace", EgressNamespace))
		return false, err
	}

	for _, entry := range seList.Items {
		if entry.Labels[externalTLSLabel] != externalTLSValue {
			return true, nil
		}
	}
	return false, nil
}

func (r *Reconciler) createServiceEntry(ctx context.Context, se *istionetworking.ServiceEntry) error {
	return r.Create(ctx, se)
}

func newHTTPSServiceEntry(host allowlist.Host) *istionetworking.ServiceEntry {
	return &istionetworking.ServiceEntry{
		ObjectMeta: v1.ObjectMeta{
			Name:        host.Name(),
			Namespace:   EgressNamespace,
			Annotations: hostAnnotations(host.Host, ""),
			Labels: map[string]string{
				"host":         host.LabelValue(),
				managedByLabel: managedByValue,
			},
		},
		Spec: istionetworkingmodels.ServiceEntry{
			Hosts: []string{host.Host},
			Ports: []*istionetworkingmodels.ServicePort{
				{
					Number:   80,
					Name:     "http",
					Protocol: "HTTP",
				},
				{
					Number:   443,
					Name:     "https",
					Protocol: "HTTPS",
				},
			},
			Resolution: istionetworkingmodels.ServiceEntry_DNS,
			Location:   istionetworkingmodels.ServiceEntry_MESH_EXTERNAL,
			ExportTo:   []string{"*"},
		},
	}
}
