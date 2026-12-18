package istio

import (
	"context"

	"github.com/navikt/union-operator/internal/allowlist"
	istionetworkingmodels "istio.io/api/networking/v1beta1"
	istionetworking "istio.io/client-go/pkg/apis/networking/v1beta1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	v1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

func (r *Reconciler) virtualServiceExists(ctx context.Context, hostName string) (bool, error) {
	vs := &istionetworking.VirtualService{}
	err := r.Get(ctx, types.NamespacedName{Name: hostName, Namespace: EgressNamespace}, vs)
	if err != nil {
		if apierrors.IsNotFound(err) {
			return false, nil
		}
		return false, err
	}

	return true, nil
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
