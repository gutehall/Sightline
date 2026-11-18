// Package fakeaws is a local stand-in for the few AWS APIs the live read calls. Tests point the real
// SDK clients at it, so the adapter is tested end to end with no network and no AWS account. It
// records every action it is asked, so a test can assert that nothing but reads arrived.
package fakeaws

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
)

const (
	VPC     = "vpc-0123456789abcdef0"
	RTB     = "rtb-0123456789abcdef0"
	VPCE    = "vpce-0123456789abcdef0"
	Subnet  = "subnet-0fedcba987654321"
	IGW     = "igw-0123456789abcdef0"
	NAT     = "nat-0123456789abcdef0"
	Managed = "arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess"
)

// Server is the fake. Set Deny to make every call fail with an access error.
type Server struct {
	*httptest.Server
	mu      sync.Mutex
	actions []string
	Deny    bool
}

// New starts a server. Close it with Server.Close.
func New() *Server {
	s := &Server{}
	s.Server = httptest.NewServer(http.HandlerFunc(s.handle))
	return s
}

// Actions returns every action received, in order.
func (s *Server) Actions() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string{}, s.actions...)
}

func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	action := r.PostForm.Get("Action")
	s.mu.Lock()
	s.actions = append(s.actions, action)
	deny := s.Deny
	s.mu.Unlock()

	w.Header().Set("Content-Type", "text/xml")
	iamCall := action == "GetPolicy" || action == "GetPolicyVersion"
	if deny {
		w.WriteHeader(http.StatusForbidden)
		if iamCall {
			fmt.Fprint(w, `<ErrorResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><Error><Type>Sender</Type><Code>AccessDenied</Code><Message>User: arn:aws:iam::111111111111:user/x is not authorized (AKIAIOSFODNN7EXAMPLE)</Message></Error><RequestId>r-1</RequestId></ErrorResponse>`)
		} else {
			fmt.Fprint(w, `<Response><Errors><Error><Code>UnauthorizedOperation</Code><Message>You are not authorized to perform this operation. AKIAIOSFODNN7EXAMPLE</Message></Error></Errors><RequestID>r-1</RequestID></Response>`)
		}
		return
	}

	const ec2ns = `xmlns="http://ec2.amazonaws.com/doc/2016-11-15/"`
	switch action {
	case "GetPolicy":
		if r.PostForm.Get("PolicyArn") != Managed {
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `<ErrorResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><Error><Type>Sender</Type><Code>NoSuchEntity</Code><Message>Policy not found</Message></Error><RequestId>r-1</RequestId></ErrorResponse>`)
			return
		}
		fmt.Fprintf(w, `<GetPolicyResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><GetPolicyResult><Policy><PolicyName>AmazonS3ReadOnlyAccess</PolicyName><DefaultVersionId>v2</DefaultVersionId><Arn>%s</Arn></Policy></GetPolicyResult><ResponseMetadata><RequestId>r-1</RequestId></ResponseMetadata></GetPolicyResponse>`, Managed)
	case "GetPolicyVersion":
		doc := url.QueryEscape(`{"Version":"2012-10-17","Statement":[{"Sid":"ReadAll","Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}`)
		fmt.Fprintf(w, `<GetPolicyVersionResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><GetPolicyVersionResult><PolicyVersion><Document>%s</Document><VersionId>%s</VersionId><IsDefaultVersion>true</IsDefaultVersion></PolicyVersion></GetPolicyVersionResult><ResponseMetadata><RequestId>r-1</RequestId></ResponseMetadata></GetPolicyVersionResponse>`, doc, r.PostForm.Get("VersionId"))
	case "DescribeRouteTables":
		// A subnet filter finds no explicit association, so the caller falls back to the main route table.
		if r.PostForm.Get("Filter.1.Name") == "association.subnet-id" {
			fmt.Fprintf(w, `<DescribeRouteTablesResponse %s><requestId>r-1</requestId><routeTableSet/></DescribeRouteTablesResponse>`, ec2ns)
			return
		}
		fmt.Fprintf(w, `<DescribeRouteTablesResponse %s><requestId>r-1</requestId><routeTableSet><item><routeTableId>%s</routeTableId><vpcId>%s</vpcId><routeSet>
		  <item><destinationPrefixListId>pl-6ea54007</destinationPrefixListId><gatewayId>%s</gatewayId><state>active</state></item>
		  <item><destinationCidrBlock>10.0.0.0/16</destinationCidrBlock><gatewayId>local</gatewayId><state>active</state></item>
		  <item><destinationCidrBlock>192.168.0.0/16</destinationCidrBlock><vpcPeeringConnectionId>pcx-0123456789abcdef0</vpcPeeringConnectionId><state>active</state></item>
		  <item><destinationCidrBlock>0.0.0.0/0</destinationCidrBlock><natGatewayId>%s</natGatewayId><state>active</state></item>
		  </routeSet></item></routeTableSet></DescribeRouteTablesResponse>`, ec2ns, RTB, VPC, VPCE, NAT)
	case "DescribeSubnets":
		fmt.Fprintf(w, `<DescribeSubnetsResponse %s><requestId>r-1</requestId><subnetSet><item><subnetId>%s</subnetId><vpcId>%s</vpcId><cidrBlock>10.0.0.0/24</cidrBlock><availabilityZone>eu-north-1a</availabilityZone></item></subnetSet></DescribeSubnetsResponse>`, ec2ns, Subnet, VPC)
	case "DescribeInternetGateways":
		fmt.Fprintf(w, `<DescribeInternetGatewaysResponse %s><requestId>r-1</requestId><internetGatewaySet><item><internetGatewayId>%s</internetGatewayId><attachmentSet><item><vpcId>%s</vpcId><state>available</state></item></attachmentSet></item></internetGatewaySet></DescribeInternetGatewaysResponse>`, ec2ns, IGW, VPC)
	case "DescribeNatGateways":
		fmt.Fprintf(w, `<DescribeNatGatewaysResponse %s><requestId>r-1</requestId><natGatewaySet><item><natGatewayId>%s</natGatewayId><subnetId>%s</subnetId><vpcId>%s</vpcId><state>available</state></item></natGatewaySet></DescribeNatGatewaysResponse>`, ec2ns, NAT, Subnet, VPC)
	case "DescribeVpcEndpoints":
		fmt.Fprintf(w, `<DescribeVpcEndpointsResponse %s><requestId>r-1</requestId><vpcEndpointSet><item><vpcEndpointId>%s</vpcEndpointId><vpcId>%s</vpcId><vpcEndpointType>Gateway</vpcEndpointType><serviceName>com.amazonaws.eu-north-1.s3</serviceName><routeTableIdSet><item>%s</item></routeTableIdSet></item></vpcEndpointSet></DescribeVpcEndpointsResponse>`, ec2ns, VPCE, VPC, RTB)
	default:
		// Anything else is not something the live read may ask. The guard should have stopped it
		// before it was sent; if it arrives, fail loudly.
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprintf(w, `<Response><Errors><Error><Code>UnsupportedOperation</Code><Message>fakeaws: %q</Message></Error></Errors></Response>`, action)
	}
}
