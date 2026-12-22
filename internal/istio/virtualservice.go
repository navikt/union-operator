package istio

import (
	"context"

	"github.com/navikt/union-operator/internal/allowlist"
	istionetworkingmodels "istio.io/api/networking/v1beta1"
	istionetworking "istio.io/client-go/pkg/apis/networking/v1beta1"
	v1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

func (r *Reconciler) virtualServiceExists(ctx context.Context, host string) (bool, error) {
	vsList := &istionetworking.VirtualServiceList{}
	if err := r.List(ctx, vsList, inEgressNamespace(), client.MatchingLabels{
		"host":         hostLabelValue(host),
		managedByLabel: managedByValue,
	}); err != nil {
		return false, err
	}
	for _, vs := range vsList.Items {
		if vs.Labels[externalTLSLabel] != externalTLSValue {
			return true, nil
		}
	}
	return false, nil
}

func newVirtualServiceForExternalHost(host *allowlist.Host) *istionetworking.VirtualService {
	return &istionetworking.VirtualService{
		ObjectMeta: v1.ObjectMeta{
			Name:        host.Name(),
			Namespace:   EgressNamespace,
			Annotations: hostAnnotations(host.Host, ""),
			Labels: map[string]string{
				"host":         host.LabelValue(),
				managedByLabel: managedByValue,
			},
		},
		Spec: istionetworkingmodels.VirtualService{
			Hosts: []string{host.Host},
			Gateways: []string{
				meshGatewayName,
				externalGatewayName,
			},
			Http: []*istionetworkingmodels.HTTPRoute{
				{
					Match: []*istionetworkingmodels.HTTPMatchRequest{
						{
							Gateways: []string{meshGatewayName},
							Port:     80,
						},
					},
					Route: []*istionetworkingmodels.HTTPRouteDestination{
						{
							Destination: &istionetworkingmodels.Destination{
								Host: externalGatewayHost,
								Port: &istionetworkingmodels.PortSelector{
									Number: 80,
								},
								Subset: host.Name(),
							},
						},
					},
				},
				{
					Match: []*istionetworkingmodels.HTTPMatchRequest{
						{
							Gateways: []string{externalGatewayName},
							Port:     80,
						},
					},
					Route: []*istionetworkingmodels.HTTPRouteDestination{
						{
							Destination: &istionetworkingmodels.Destination{
								Host: host.Host,
								Port: &istionetworkingmodels.PortSelector{
									Number: 443,
								},
							},
						},
					},
				},
			},
		},
	}
}
