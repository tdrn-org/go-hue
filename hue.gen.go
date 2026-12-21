// Generated from api.ClientWithResponsesInterface
package hue

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"runtime"
	"strings"

	"github.com/tdrn-org/go-hue/api"
)

// ErrClientFailure indicates a system error while invoking the REST API.
var ErrClientFailure = errors.New("client call failure")

// ErrAPIFailure indicates an API error while invoking the REST API.
var ErrAPIFailure = errors.New("API failure")

// Client instances are used to access the REST API.
type Client struct {
	apiURL                  *url.URL
	apiClient               api.ClientWithResponsesInterface
	httpClient              api.HttpRequestDoer
	logger                  *slog.Logger
	requestEditors          []api.RequestEditorFn
	checkAPIResponseHandler func(*http.Response, any) (bool, error)
}

// ClientOption interface is used to set Client options during Client creation.
type ClientOption interface {
	// Apply sets one or more options in the given Client instance.
	Apply(client *Client)
}

// ClientOptionFunc type is used to wrap functions into a ClientOption instance.
type ClientOptionFunc func(client *Client)

// Apply sets one or more options in the given Client instance.
func (f ClientOptionFunc) Apply(client *Client) {
	f(client)
}

// WithHttpClient sets a Client instance's [http.Client] which is used
// to access the REST API.
func WithHttpClient(httpClient api.HttpRequestDoer) ClientOptionFunc {
	return func(client *Client) {
		client.httpClient = httpClient
	}
}

// WithLogger sets a Client instance's [slog.Logger] which is used
// for logging.
func WithLogger(logger *slog.Logger) ClientOptionFunc {
	return func(client *Client) {
		client.logger = logger
	}
}

// WithCheckAPIResponseHandler sets the check API response handler to invoke for extended
// API result checks.
//
// This handler is invoked everytime an API call returns without a system error. The returned
// bool value indicates whether the API call should be retried right away (e.g. after re-authentication).
// A returned nil error indicates success and the API response is forwarded to the caller. Otherwise
// the returned error is forwarded to the call.
func WithCheckAPIResponseHandler(checkAPIResponseHandler func(*http.Response, any) (bool, error)) ClientOptionFunc {
	return func(client *Client) {
		client.checkAPIResponseHandler = checkAPIResponseHandler
	}
}

// WithRequestEditors sets the [api.RequestEditorFn]s to applied to to each
// request issued via this Client instance.
func WithRequestEditors(requestEditors ...api.RequestEditorFn) ClientOptionFunc {
	return func(client *Client) {
		client.requestEditors = append(client.requestEditors, requestEditors...)
	}
}

func newClient(apiURL *url.URL, options ...ClientOption) (*Client, error) {
	client := &Client{
		apiURL: apiURL,
	}
	for _, option := range options {
		option.Apply(client)
	}
	if client.httpClient == nil {
		client.httpClient = &http.Client{}
	}
	if client.logger == nil {
		client.logger = slog.With(slog.String("client", apiURL.String()))
	}
	apiClient, err := api.NewClientWithResponses(apiURL.String(), api.WithHTTPClient(client.httpClient), api.WithRequestEditorFn(client.prepareRequest()))
	if err != nil {
		return nil, fmt.Errorf("failed to create client (cause: %w)", err)
	}
	client.apiClient = apiClient
	return client, nil
}

// See [api.ClientWithResponsesInterface.AuthenticateWithBodyWithResponse]
func (client *Client) AuthenticateWithBody(ctx context.Context, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.AuthenticateResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.AuthenticateWithBodyWithResponse(ctx, contentType, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.AuthenticateWithResponse]
func (client *Client) Authenticate(ctx context.Context, body api.AuthenticateJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.AuthenticateResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.AuthenticateWithResponse(ctx, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.CreateRoomWithBodyWithResponse]
func (client *Client) CreateRoomWithBody(ctx context.Context, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.CreateRoomResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.CreateRoomWithBodyWithResponse(ctx, contentType, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.CreateRoomWithResponse]
func (client *Client) CreateRoom(ctx context.Context, body api.CreateRoomJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.CreateRoomResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.CreateRoomWithResponse(ctx, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.CreateSceneWithBodyWithResponse]
func (client *Client) CreateSceneWithBody(ctx context.Context, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.CreateSceneResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.CreateSceneWithBodyWithResponse(ctx, contentType, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.CreateSceneWithResponse]
func (client *Client) CreateScene(ctx context.Context, body api.CreateSceneJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.CreateSceneResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.CreateSceneWithResponse(ctx, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.CreateSmartSceneWithBodyWithResponse]
func (client *Client) CreateSmartSceneWithBody(ctx context.Context, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.CreateSmartSceneResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.CreateSmartSceneWithBodyWithResponse(ctx, contentType, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.CreateSmartSceneWithResponse]
func (client *Client) CreateSmartScene(ctx context.Context, body api.CreateSmartSceneJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.CreateSmartSceneResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.CreateSmartSceneWithResponse(ctx, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.CreateZoneWithBodyWithResponse]
func (client *Client) CreateZoneWithBody(ctx context.Context, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.CreateZoneResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.CreateZoneWithBodyWithResponse(ctx, contentType, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.CreateZoneWithResponse]
func (client *Client) CreateZone(ctx context.Context, body api.CreateZoneJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.CreateZoneResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.CreateZoneWithResponse(ctx, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.DeleteDeviceWithResponse]
func (client *Client) DeleteDevice(ctx context.Context, deviceId string, reqEditors ...api.RequestEditorFn) (*api.DeleteDeviceResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.DeleteDeviceWithResponse(ctx, deviceId, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.DeleteRoomWithResponse]
func (client *Client) DeleteRoom(ctx context.Context, roomId string, reqEditors ...api.RequestEditorFn) (*api.DeleteRoomResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.DeleteRoomWithResponse(ctx, roomId, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.DeleteSceneWithResponse]
func (client *Client) DeleteScene(ctx context.Context, sceneId string, reqEditors ...api.RequestEditorFn) (*api.DeleteSceneResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.DeleteSceneWithResponse(ctx, sceneId, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.DeleteSmartSceneWithResponse]
func (client *Client) DeleteSmartScene(ctx context.Context, sceneId string, reqEditors ...api.RequestEditorFn) (*api.DeleteSmartSceneResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.DeleteSmartSceneWithResponse(ctx, sceneId, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.DeleteZoneWithResponse]
func (client *Client) DeleteZone(ctx context.Context, zoneId string, reqEditors ...api.RequestEditorFn) (*api.DeleteZoneResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.DeleteZoneWithResponse(ctx, zoneId, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetBehaviorInstanceWithResponse]
func (client *Client) GetBehaviorInstance(ctx context.Context, behaviorInstanceId string, reqEditors ...api.RequestEditorFn) (*api.GetBehaviorInstanceResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetBehaviorInstanceWithResponse(ctx, behaviorInstanceId, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetBehaviorInstancesWithResponse]
func (client *Client) GetBehaviorInstances(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetBehaviorInstancesResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetBehaviorInstancesWithResponse(ctx, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetBehaviorScriptWithResponse]
func (client *Client) GetBehaviorScript(ctx context.Context, behaviorScriptId string, reqEditors ...api.RequestEditorFn) (*api.GetBehaviorScriptResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetBehaviorScriptWithResponse(ctx, behaviorScriptId, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetBehaviorScriptsWithResponse]
func (client *Client) GetBehaviorScripts(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetBehaviorScriptsResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetBehaviorScriptsWithResponse(ctx, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetBellButtonWithResponse]
func (client *Client) GetBellButton(ctx context.Context, bellButtonId string, reqEditors ...api.RequestEditorFn) (*api.GetBellButtonResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetBellButtonWithResponse(ctx, bellButtonId, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetBellButtonsWithResponse]
func (client *Client) GetBellButtons(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetBellButtonsResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetBellButtonsWithResponse(ctx, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetBridgeHomeWithResponse]
func (client *Client) GetBridgeHome(ctx context.Context, bridgeHomeId string, reqEditors ...api.RequestEditorFn) (*api.GetBridgeHomeResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetBridgeHomeWithResponse(ctx, bridgeHomeId, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetBridgeHomesWithResponse]
func (client *Client) GetBridgeHomes(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetBridgeHomesResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetBridgeHomesWithResponse(ctx, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetBridgeWithResponse]
func (client *Client) GetBridge(ctx context.Context, bridgeId string, reqEditors ...api.RequestEditorFn) (*api.GetBridgeResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetBridgeWithResponse(ctx, bridgeId, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetBridgesWithResponse]
func (client *Client) GetBridges(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetBridgesResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetBridgesWithResponse(ctx, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetButtonWithResponse]
func (client *Client) GetButton(ctx context.Context, buttonId string, reqEditors ...api.RequestEditorFn) (*api.GetButtonResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetButtonWithResponse(ctx, buttonId, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetButtonsWithResponse]
func (client *Client) GetButtons(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetButtonsResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetButtonsWithResponse(ctx, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetCameraMotionWithResponse]
func (client *Client) GetCameraMotion(ctx context.Context, cameraMotionId string, reqEditors ...api.RequestEditorFn) (*api.GetCameraMotionResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetCameraMotionWithResponse(ctx, cameraMotionId, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetCameraMotionsWithResponse]
func (client *Client) GetCameraMotions(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetCameraMotionsResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetCameraMotionsWithResponse(ctx, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetContactWithResponse]
func (client *Client) GetContact(ctx context.Context, contactId string, reqEditors ...api.RequestEditorFn) (*api.GetContactResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetContactWithResponse(ctx, contactId, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetContactsWithResponse]
func (client *Client) GetContacts(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetContactsResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetContactsWithResponse(ctx, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetConvenienceAreaMotionWithResponse]
func (client *Client) GetConvenienceAreaMotion(ctx context.Context, convenienceAreaMotionId string, reqEditors ...api.RequestEditorFn) (*api.GetConvenienceAreaMotionResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetConvenienceAreaMotionWithResponse(ctx, convenienceAreaMotionId, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetConvenienceAreaMotionsWithResponse]
func (client *Client) GetConvenienceAreaMotions(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetConvenienceAreaMotionsResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetConvenienceAreaMotionsWithResponse(ctx, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetDevicePowerWithResponse]
func (client *Client) GetDevicePower(ctx context.Context, deviceId string, reqEditors ...api.RequestEditorFn) (*api.GetDevicePowerResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetDevicePowerWithResponse(ctx, deviceId, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetDevicePowersWithResponse]
func (client *Client) GetDevicePowers(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetDevicePowersResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetDevicePowersWithResponse(ctx, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetDeviceSoftwareUpdateWithResponse]
func (client *Client) GetDeviceSoftwareUpdate(ctx context.Context, deviceSoftwareUpdateId string, reqEditors ...api.RequestEditorFn) (*api.GetDeviceSoftwareUpdateResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetDeviceSoftwareUpdateWithResponse(ctx, deviceSoftwareUpdateId, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetDeviceSoftwareUpdatesWithResponse]
func (client *Client) GetDeviceSoftwareUpdates(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetDeviceSoftwareUpdatesResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetDeviceSoftwareUpdatesWithResponse(ctx, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetDeviceWithResponse]
func (client *Client) GetDevice(ctx context.Context, deviceId string, reqEditors ...api.RequestEditorFn) (*api.GetDeviceResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetDeviceWithResponse(ctx, deviceId, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetDevicesWithResponse]
func (client *Client) GetDevices(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetDevicesResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetDevicesWithResponse(ctx, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetEntertainmentConfigurationWithResponse]
func (client *Client) GetEntertainmentConfiguration(ctx context.Context, entertainmentConfigurationId string, reqEditors ...api.RequestEditorFn) (*api.GetEntertainmentConfigurationResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetEntertainmentConfigurationWithResponse(ctx, entertainmentConfigurationId, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetEntertainmentConfigurationsWithResponse]
func (client *Client) GetEntertainmentConfigurations(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetEntertainmentConfigurationsResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetEntertainmentConfigurationsWithResponse(ctx, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetEntertainmentWithResponse]
func (client *Client) GetEntertainment(ctx context.Context, entertainmentId string, reqEditors ...api.RequestEditorFn) (*api.GetEntertainmentResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetEntertainmentWithResponse(ctx, entertainmentId, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetEntertainmentsWithResponse]
func (client *Client) GetEntertainments(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetEntertainmentsResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetEntertainmentsWithResponse(ctx, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetEventStreamWithResponse]
func (client *Client) GetEventStream(ctx context.Context, params *api.GetEventStreamParams, reqEditors ...api.RequestEditorFn) (*api.GetEventStreamResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetEventStreamWithResponse(ctx, params, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetGeofenceClientWithResponse]
func (client *Client) GetGeofenceClient(ctx context.Context, geofenceClientId string, reqEditors ...api.RequestEditorFn) (*api.GetGeofenceClientResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetGeofenceClientWithResponse(ctx, geofenceClientId, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetGeofenceClientsWithResponse]
func (client *Client) GetGeofenceClients(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetGeofenceClientsResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetGeofenceClientsWithResponse(ctx, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetGeolocationWithResponse]
func (client *Client) GetGeolocation(ctx context.Context, geolocationId string, reqEditors ...api.RequestEditorFn) (*api.GetGeolocationResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetGeolocationWithResponse(ctx, geolocationId, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetGeolocationsWithResponse]
func (client *Client) GetGeolocations(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetGeolocationsResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetGeolocationsWithResponse(ctx, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetGroupedLightLevelWithResponse]
func (client *Client) GetGroupedLightLevel(ctx context.Context, groupedLightLevelId string, reqEditors ...api.RequestEditorFn) (*api.GetGroupedLightLevelResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetGroupedLightLevelWithResponse(ctx, groupedLightLevelId, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetGroupedLightLevelsWithResponse]
func (client *Client) GetGroupedLightLevels(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetGroupedLightLevelsResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetGroupedLightLevelsWithResponse(ctx, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetGroupedLightWithResponse]
func (client *Client) GetGroupedLight(ctx context.Context, groupedLightId string, reqEditors ...api.RequestEditorFn) (*api.GetGroupedLightResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetGroupedLightWithResponse(ctx, groupedLightId, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetGroupedLightsWithResponse]
func (client *Client) GetGroupedLights(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetGroupedLightsResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetGroupedLightsWithResponse(ctx, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetGroupedMotionWithResponse]
func (client *Client) GetGroupedMotion(ctx context.Context, groupedMotionId string, reqEditors ...api.RequestEditorFn) (*api.GetGroupedMotionResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetGroupedMotionWithResponse(ctx, groupedMotionId, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetGroupedMotionsWithResponse]
func (client *Client) GetGroupedMotions(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetGroupedMotionsResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetGroupedMotionsWithResponse(ctx, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetHomekitWithResponse]
func (client *Client) GetHomekit(ctx context.Context, homekitId string, reqEditors ...api.RequestEditorFn) (*api.GetHomekitResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetHomekitWithResponse(ctx, homekitId, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetHomekitsWithResponse]
func (client *Client) GetHomekits(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetHomekitsResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetHomekitsWithResponse(ctx, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetLightLevelWithResponse]
func (client *Client) GetLightLevel(ctx context.Context, lightId string, reqEditors ...api.RequestEditorFn) (*api.GetLightLevelResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetLightLevelWithResponse(ctx, lightId, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetLightLevelsWithResponse]
func (client *Client) GetLightLevels(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetLightLevelsResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetLightLevelsWithResponse(ctx, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetLightWithResponse]
func (client *Client) GetLight(ctx context.Context, lightId string, reqEditors ...api.RequestEditorFn) (*api.GetLightResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetLightWithResponse(ctx, lightId, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetLightsWithResponse]
func (client *Client) GetLights(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetLightsResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetLightsWithResponse(ctx, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetMatterFabricWithResponse]
func (client *Client) GetMatterFabric(ctx context.Context, matterFabricId string, reqEditors ...api.RequestEditorFn) (*api.GetMatterFabricResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetMatterFabricWithResponse(ctx, matterFabricId, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetMatterFabricsWithResponse]
func (client *Client) GetMatterFabrics(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetMatterFabricsResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetMatterFabricsWithResponse(ctx, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetMatterWithResponse]
func (client *Client) GetMatter(ctx context.Context, matterId string, reqEditors ...api.RequestEditorFn) (*api.GetMatterResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetMatterWithResponse(ctx, matterId, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetMattersWithResponse]
func (client *Client) GetMatters(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetMattersResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetMattersWithResponse(ctx, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetMotionAreaCandidateWithResponse]
func (client *Client) GetMotionAreaCandidate(ctx context.Context, motionAreaCandidateId string, reqEditors ...api.RequestEditorFn) (*api.GetMotionAreaCandidateResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetMotionAreaCandidateWithResponse(ctx, motionAreaCandidateId, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetMotionAreaCandidatesWithResponse]
func (client *Client) GetMotionAreaCandidates(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetMotionAreaCandidatesResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetMotionAreaCandidatesWithResponse(ctx, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetMotionAreaConfigurationWithResponse]
func (client *Client) GetMotionAreaConfiguration(ctx context.Context, motionAreaConfigurationId string, reqEditors ...api.RequestEditorFn) (*api.GetMotionAreaConfigurationResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetMotionAreaConfigurationWithResponse(ctx, motionAreaConfigurationId, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetMotionAreaConfigurationsWithResponse]
func (client *Client) GetMotionAreaConfigurations(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetMotionAreaConfigurationsResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetMotionAreaConfigurationsWithResponse(ctx, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetMotionSensorWithResponse]
func (client *Client) GetMotionSensor(ctx context.Context, motionId string, reqEditors ...api.RequestEditorFn) (*api.GetMotionSensorResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetMotionSensorWithResponse(ctx, motionId, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetMotionSensorsWithResponse]
func (client *Client) GetMotionSensors(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetMotionSensorsResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetMotionSensorsWithResponse(ctx, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetRelativeRotariesWithResponse]
func (client *Client) GetRelativeRotaries(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetRelativeRotariesResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetRelativeRotariesWithResponse(ctx, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetRelativeRotaryWithResponse]
func (client *Client) GetRelativeRotary(ctx context.Context, relativeRotaryId string, reqEditors ...api.RequestEditorFn) (*api.GetRelativeRotaryResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetRelativeRotaryWithResponse(ctx, relativeRotaryId, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetResourcesWithResponse]
func (client *Client) GetResources(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetResourcesResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetResourcesWithResponse(ctx, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetRoomWithResponse]
func (client *Client) GetRoom(ctx context.Context, roomId string, reqEditors ...api.RequestEditorFn) (*api.GetRoomResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetRoomWithResponse(ctx, roomId, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetRoomsWithResponse]
func (client *Client) GetRooms(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetRoomsResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetRoomsWithResponse(ctx, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetSceneWithResponse]
func (client *Client) GetScene(ctx context.Context, sceneId string, reqEditors ...api.RequestEditorFn) (*api.GetSceneResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetSceneWithResponse(ctx, sceneId, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetScenesWithResponse]
func (client *Client) GetScenes(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetScenesResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetScenesWithResponse(ctx, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetSecurityAreaMotionWithResponse]
func (client *Client) GetSecurityAreaMotion(ctx context.Context, securityAreaMotionId string, reqEditors ...api.RequestEditorFn) (*api.GetSecurityAreaMotionResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetSecurityAreaMotionWithResponse(ctx, securityAreaMotionId, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetSecurityAreaMotionsWithResponse]
func (client *Client) GetSecurityAreaMotions(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetSecurityAreaMotionsResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetSecurityAreaMotionsWithResponse(ctx, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetServiceGroupWithResponse]
func (client *Client) GetServiceGroup(ctx context.Context, serviceGroupId string, reqEditors ...api.RequestEditorFn) (*api.GetServiceGroupResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetServiceGroupWithResponse(ctx, serviceGroupId, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetServiceGroupsWithResponse]
func (client *Client) GetServiceGroups(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetServiceGroupsResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetServiceGroupsWithResponse(ctx, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetSmartSceneWithResponse]
func (client *Client) GetSmartScene(ctx context.Context, sceneId string, reqEditors ...api.RequestEditorFn) (*api.GetSmartSceneResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetSmartSceneWithResponse(ctx, sceneId, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetSmartScenesWithResponse]
func (client *Client) GetSmartScenes(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetSmartScenesResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetSmartScenesWithResponse(ctx, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetSpeakerWithResponse]
func (client *Client) GetSpeaker(ctx context.Context, speakerId string, reqEditors ...api.RequestEditorFn) (*api.GetSpeakerResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetSpeakerWithResponse(ctx, speakerId, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetSpeakersWithResponse]
func (client *Client) GetSpeakers(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetSpeakersResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetSpeakersWithResponse(ctx, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetTamperWithResponse]
func (client *Client) GetTamper(ctx context.Context, tamperId string, reqEditors ...api.RequestEditorFn) (*api.GetTamperResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetTamperWithResponse(ctx, tamperId, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetTampersWithResponse]
func (client *Client) GetTampers(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetTampersResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetTampersWithResponse(ctx, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetTemperatureWithResponse]
func (client *Client) GetTemperature(ctx context.Context, temperatureId string, reqEditors ...api.RequestEditorFn) (*api.GetTemperatureResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetTemperatureWithResponse(ctx, temperatureId, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetTemperaturesWithResponse]
func (client *Client) GetTemperatures(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetTemperaturesResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetTemperaturesWithResponse(ctx, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetWifiConnectivitiesWithResponse]
func (client *Client) GetWifiConnectivities(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetWifiConnectivitiesResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetWifiConnectivitiesWithResponse(ctx, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetWifiConnectivityWithResponse]
func (client *Client) GetWifiConnectivity(ctx context.Context, wifiConnectivityId string, reqEditors ...api.RequestEditorFn) (*api.GetWifiConnectivityResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetWifiConnectivityWithResponse(ctx, wifiConnectivityId, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetZgpConnectivitiesWithResponse]
func (client *Client) GetZgpConnectivities(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetZgpConnectivitiesResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetZgpConnectivitiesWithResponse(ctx, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetZgpConnectivityWithResponse]
func (client *Client) GetZgpConnectivity(ctx context.Context, zgpConnectivityId string, reqEditors ...api.RequestEditorFn) (*api.GetZgpConnectivityResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetZgpConnectivityWithResponse(ctx, zgpConnectivityId, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetZigbeeConnectivitiesWithResponse]
func (client *Client) GetZigbeeConnectivities(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetZigbeeConnectivitiesResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetZigbeeConnectivitiesWithResponse(ctx, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetZigbeeConnectivityWithResponse]
func (client *Client) GetZigbeeConnectivity(ctx context.Context, zigbeeConnectivityId string, reqEditors ...api.RequestEditorFn) (*api.GetZigbeeConnectivityResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetZigbeeConnectivityWithResponse(ctx, zigbeeConnectivityId, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetZigbeeDeviceDiscoveriesWithResponse]
func (client *Client) GetZigbeeDeviceDiscoveries(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetZigbeeDeviceDiscoveriesResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetZigbeeDeviceDiscoveriesWithResponse(ctx, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetZigbeeDeviceDiscoveryWithResponse]
func (client *Client) GetZigbeeDeviceDiscovery(ctx context.Context, zigbeeDeviceDiscoveryId string, reqEditors ...api.RequestEditorFn) (*api.GetZigbeeDeviceDiscoveryResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetZigbeeDeviceDiscoveryWithResponse(ctx, zigbeeDeviceDiscoveryId, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetZoneWithResponse]
func (client *Client) GetZone(ctx context.Context, zoneId string, reqEditors ...api.RequestEditorFn) (*api.GetZoneResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetZoneWithResponse(ctx, zoneId, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.GetZonesWithResponse]
func (client *Client) GetZones(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetZonesResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.GetZonesWithResponse(ctx, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateBehaviorInstanceWithBodyWithResponse]
func (client *Client) UpdateBehaviorInstanceWithBody(ctx context.Context, behaviorInstanceId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateBehaviorInstanceResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateBehaviorInstanceWithBodyWithResponse(ctx, behaviorInstanceId, contentType, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateBehaviorInstanceWithResponse]
func (client *Client) UpdateBehaviorInstance(ctx context.Context, behaviorInstanceId string, body api.UpdateBehaviorInstanceJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateBehaviorInstanceResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateBehaviorInstanceWithResponse(ctx, behaviorInstanceId, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateBehaviorScriptWithBodyWithResponse]
func (client *Client) UpdateBehaviorScriptWithBody(ctx context.Context, behaviorScriptId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateBehaviorScriptResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateBehaviorScriptWithBodyWithResponse(ctx, behaviorScriptId, contentType, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateBehaviorScriptWithResponse]
func (client *Client) UpdateBehaviorScript(ctx context.Context, behaviorScriptId string, body api.UpdateBehaviorScriptJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateBehaviorScriptResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateBehaviorScriptWithResponse(ctx, behaviorScriptId, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateBellButtonWithBodyWithResponse]
func (client *Client) UpdateBellButtonWithBody(ctx context.Context, bellButtonId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateBellButtonResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateBellButtonWithBodyWithResponse(ctx, bellButtonId, contentType, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateBellButtonWithResponse]
func (client *Client) UpdateBellButton(ctx context.Context, bellButtonId string, body api.UpdateBellButtonJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateBellButtonResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateBellButtonWithResponse(ctx, bellButtonId, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateBridgeWithBodyWithResponse]
func (client *Client) UpdateBridgeWithBody(ctx context.Context, bridgeId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateBridgeResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateBridgeWithBodyWithResponse(ctx, bridgeId, contentType, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateBridgeWithResponse]
func (client *Client) UpdateBridge(ctx context.Context, bridgeId string, body api.UpdateBridgeJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateBridgeResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateBridgeWithResponse(ctx, bridgeId, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateButtonWithBodyWithResponse]
func (client *Client) UpdateButtonWithBody(ctx context.Context, buttonId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateButtonResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateButtonWithBodyWithResponse(ctx, buttonId, contentType, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateButtonWithResponse]
func (client *Client) UpdateButton(ctx context.Context, buttonId string, body api.UpdateButtonJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateButtonResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateButtonWithResponse(ctx, buttonId, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateCameraMotionWithBodyWithResponse]
func (client *Client) UpdateCameraMotionWithBody(ctx context.Context, cameraMotionId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateCameraMotionResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateCameraMotionWithBodyWithResponse(ctx, cameraMotionId, contentType, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateCameraMotionWithResponse]
func (client *Client) UpdateCameraMotion(ctx context.Context, cameraMotionId string, body api.UpdateCameraMotionJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateCameraMotionResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateCameraMotionWithResponse(ctx, cameraMotionId, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateContactWithBodyWithResponse]
func (client *Client) UpdateContactWithBody(ctx context.Context, contactId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateContactResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateContactWithBodyWithResponse(ctx, contactId, contentType, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateContactWithResponse]
func (client *Client) UpdateContact(ctx context.Context, contactId string, body api.UpdateContactJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateContactResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateContactWithResponse(ctx, contactId, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateConvenienceAreaMotionWithBodyWithResponse]
func (client *Client) UpdateConvenienceAreaMotionWithBody(ctx context.Context, convenienceAreaMotionId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateConvenienceAreaMotionResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateConvenienceAreaMotionWithBodyWithResponse(ctx, convenienceAreaMotionId, contentType, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateConvenienceAreaMotionWithResponse]
func (client *Client) UpdateConvenienceAreaMotion(ctx context.Context, convenienceAreaMotionId string, body api.UpdateConvenienceAreaMotionJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateConvenienceAreaMotionResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateConvenienceAreaMotionWithResponse(ctx, convenienceAreaMotionId, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateDeviceSoftwareUpdateWithBodyWithResponse]
func (client *Client) UpdateDeviceSoftwareUpdateWithBody(ctx context.Context, deviceSoftwareUpdateId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateDeviceSoftwareUpdateResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateDeviceSoftwareUpdateWithBodyWithResponse(ctx, deviceSoftwareUpdateId, contentType, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateDeviceSoftwareUpdateWithResponse]
func (client *Client) UpdateDeviceSoftwareUpdate(ctx context.Context, deviceSoftwareUpdateId string, body api.UpdateDeviceSoftwareUpdateJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateDeviceSoftwareUpdateResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateDeviceSoftwareUpdateWithResponse(ctx, deviceSoftwareUpdateId, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateDeviceWithBodyWithResponse]
func (client *Client) UpdateDeviceWithBody(ctx context.Context, deviceId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateDeviceResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateDeviceWithBodyWithResponse(ctx, deviceId, contentType, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateDeviceWithResponse]
func (client *Client) UpdateDevice(ctx context.Context, deviceId string, body api.UpdateDeviceJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateDeviceResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateDeviceWithResponse(ctx, deviceId, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateEntertainmentConfigurationWithBodyWithResponse]
func (client *Client) UpdateEntertainmentConfigurationWithBody(ctx context.Context, entertainmentConfigurationId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateEntertainmentConfigurationResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateEntertainmentConfigurationWithBodyWithResponse(ctx, entertainmentConfigurationId, contentType, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateEntertainmentConfigurationWithResponse]
func (client *Client) UpdateEntertainmentConfiguration(ctx context.Context, entertainmentConfigurationId string, body api.UpdateEntertainmentConfigurationJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateEntertainmentConfigurationResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateEntertainmentConfigurationWithResponse(ctx, entertainmentConfigurationId, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateEntertainmentWithBodyWithResponse]
func (client *Client) UpdateEntertainmentWithBody(ctx context.Context, entertainmentId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateEntertainmentResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateEntertainmentWithBodyWithResponse(ctx, entertainmentId, contentType, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateEntertainmentWithResponse]
func (client *Client) UpdateEntertainment(ctx context.Context, entertainmentId string, body api.UpdateEntertainmentJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateEntertainmentResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateEntertainmentWithResponse(ctx, entertainmentId, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateGeofenceClientWithBodyWithResponse]
func (client *Client) UpdateGeofenceClientWithBody(ctx context.Context, geofenceClientId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateGeofenceClientResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateGeofenceClientWithBodyWithResponse(ctx, geofenceClientId, contentType, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateGeofenceClientWithResponse]
func (client *Client) UpdateGeofenceClient(ctx context.Context, geofenceClientId string, body api.UpdateGeofenceClientJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateGeofenceClientResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateGeofenceClientWithResponse(ctx, geofenceClientId, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateGeolocationWithBodyWithResponse]
func (client *Client) UpdateGeolocationWithBody(ctx context.Context, geolocationId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateGeolocationResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateGeolocationWithBodyWithResponse(ctx, geolocationId, contentType, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateGeolocationWithResponse]
func (client *Client) UpdateGeolocation(ctx context.Context, geolocationId string, body api.UpdateGeolocationJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateGeolocationResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateGeolocationWithResponse(ctx, geolocationId, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateGroupedLightLevelWithBodyWithResponse]
func (client *Client) UpdateGroupedLightLevelWithBody(ctx context.Context, groupedLightLevelId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateGroupedLightLevelResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateGroupedLightLevelWithBodyWithResponse(ctx, groupedLightLevelId, contentType, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateGroupedLightLevelWithResponse]
func (client *Client) UpdateGroupedLightLevel(ctx context.Context, groupedLightLevelId string, body api.UpdateGroupedLightLevelJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateGroupedLightLevelResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateGroupedLightLevelWithResponse(ctx, groupedLightLevelId, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateGroupedLightWithBodyWithResponse]
func (client *Client) UpdateGroupedLightWithBody(ctx context.Context, groupedLightId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateGroupedLightResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateGroupedLightWithBodyWithResponse(ctx, groupedLightId, contentType, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateGroupedLightWithResponse]
func (client *Client) UpdateGroupedLight(ctx context.Context, groupedLightId string, body api.UpdateGroupedLightJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateGroupedLightResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateGroupedLightWithResponse(ctx, groupedLightId, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateGroupedMotionWithBodyWithResponse]
func (client *Client) UpdateGroupedMotionWithBody(ctx context.Context, groupedMotionId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateGroupedMotionResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateGroupedMotionWithBodyWithResponse(ctx, groupedMotionId, contentType, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateGroupedMotionWithResponse]
func (client *Client) UpdateGroupedMotion(ctx context.Context, groupedMotionId string, body api.UpdateGroupedMotionJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateGroupedMotionResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateGroupedMotionWithResponse(ctx, groupedMotionId, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateHomekitWithBodyWithResponse]
func (client *Client) UpdateHomekitWithBody(ctx context.Context, homekitId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateHomekitResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateHomekitWithBodyWithResponse(ctx, homekitId, contentType, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateHomekitWithResponse]
func (client *Client) UpdateHomekit(ctx context.Context, homekitId string, body api.UpdateHomekitJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateHomekitResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateHomekitWithResponse(ctx, homekitId, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateLightLevelWithBodyWithResponse]
func (client *Client) UpdateLightLevelWithBody(ctx context.Context, lightId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateLightLevelResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateLightLevelWithBodyWithResponse(ctx, lightId, contentType, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateLightLevelWithResponse]
func (client *Client) UpdateLightLevel(ctx context.Context, lightId string, body api.UpdateLightLevelJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateLightLevelResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateLightLevelWithResponse(ctx, lightId, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateLightWithBodyWithResponse]
func (client *Client) UpdateLightWithBody(ctx context.Context, lightId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateLightResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateLightWithBodyWithResponse(ctx, lightId, contentType, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateLightWithResponse]
func (client *Client) UpdateLight(ctx context.Context, lightId string, body api.UpdateLightJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateLightResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateLightWithResponse(ctx, lightId, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateMatterFabricWithBodyWithResponse]
func (client *Client) UpdateMatterFabricWithBody(ctx context.Context, matterFabricId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateMatterFabricResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateMatterFabricWithBodyWithResponse(ctx, matterFabricId, contentType, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateMatterFabricWithResponse]
func (client *Client) UpdateMatterFabric(ctx context.Context, matterFabricId string, body api.UpdateMatterFabricJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateMatterFabricResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateMatterFabricWithResponse(ctx, matterFabricId, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateMatterWithBodyWithResponse]
func (client *Client) UpdateMatterWithBody(ctx context.Context, matterId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateMatterResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateMatterWithBodyWithResponse(ctx, matterId, contentType, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateMatterWithResponse]
func (client *Client) UpdateMatter(ctx context.Context, matterId string, body api.UpdateMatterJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateMatterResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateMatterWithResponse(ctx, matterId, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateMotionAreaCandidateWithBodyWithResponse]
func (client *Client) UpdateMotionAreaCandidateWithBody(ctx context.Context, motionAreaCandidateId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateMotionAreaCandidateResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateMotionAreaCandidateWithBodyWithResponse(ctx, motionAreaCandidateId, contentType, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateMotionAreaCandidateWithResponse]
func (client *Client) UpdateMotionAreaCandidate(ctx context.Context, motionAreaCandidateId string, body api.UpdateMotionAreaCandidateJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateMotionAreaCandidateResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateMotionAreaCandidateWithResponse(ctx, motionAreaCandidateId, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateMotionAreaConfigurationWithBodyWithResponse]
func (client *Client) UpdateMotionAreaConfigurationWithBody(ctx context.Context, motionAreaConfigurationId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateMotionAreaConfigurationResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateMotionAreaConfigurationWithBodyWithResponse(ctx, motionAreaConfigurationId, contentType, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateMotionAreaConfigurationWithResponse]
func (client *Client) UpdateMotionAreaConfiguration(ctx context.Context, motionAreaConfigurationId string, body api.UpdateMotionAreaConfigurationJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateMotionAreaConfigurationResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateMotionAreaConfigurationWithResponse(ctx, motionAreaConfigurationId, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateMotionSensorWithBodyWithResponse]
func (client *Client) UpdateMotionSensorWithBody(ctx context.Context, motionId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateMotionSensorResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateMotionSensorWithBodyWithResponse(ctx, motionId, contentType, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateMotionSensorWithResponse]
func (client *Client) UpdateMotionSensor(ctx context.Context, motionId string, body api.UpdateMotionSensorJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateMotionSensorResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateMotionSensorWithResponse(ctx, motionId, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateRelativeRotaryWithBodyWithResponse]
func (client *Client) UpdateRelativeRotaryWithBody(ctx context.Context, relativeRotaryId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateRelativeRotaryResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateRelativeRotaryWithBodyWithResponse(ctx, relativeRotaryId, contentType, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateRelativeRotaryWithResponse]
func (client *Client) UpdateRelativeRotary(ctx context.Context, relativeRotaryId string, body api.UpdateRelativeRotaryJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateRelativeRotaryResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateRelativeRotaryWithResponse(ctx, relativeRotaryId, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateRoomWithBodyWithResponse]
func (client *Client) UpdateRoomWithBody(ctx context.Context, roomId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateRoomResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateRoomWithBodyWithResponse(ctx, roomId, contentType, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateRoomWithResponse]
func (client *Client) UpdateRoom(ctx context.Context, roomId string, body api.UpdateRoomJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateRoomResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateRoomWithResponse(ctx, roomId, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateSceneWithBodyWithResponse]
func (client *Client) UpdateSceneWithBody(ctx context.Context, sceneId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateSceneResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateSceneWithBodyWithResponse(ctx, sceneId, contentType, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateSceneWithResponse]
func (client *Client) UpdateScene(ctx context.Context, sceneId string, body api.UpdateSceneJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateSceneResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateSceneWithResponse(ctx, sceneId, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateSecurityAreaMotionWithBodyWithResponse]
func (client *Client) UpdateSecurityAreaMotionWithBody(ctx context.Context, securityAreaMotionId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateSecurityAreaMotionResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateSecurityAreaMotionWithBodyWithResponse(ctx, securityAreaMotionId, contentType, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateSecurityAreaMotionWithResponse]
func (client *Client) UpdateSecurityAreaMotion(ctx context.Context, securityAreaMotionId string, body api.UpdateSecurityAreaMotionJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateSecurityAreaMotionResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateSecurityAreaMotionWithResponse(ctx, securityAreaMotionId, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateServiceGroupWithBodyWithResponse]
func (client *Client) UpdateServiceGroupWithBody(ctx context.Context, serviceGroupId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateServiceGroupResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateServiceGroupWithBodyWithResponse(ctx, serviceGroupId, contentType, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateServiceGroupWithResponse]
func (client *Client) UpdateServiceGroup(ctx context.Context, serviceGroupId string, body api.UpdateServiceGroupJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateServiceGroupResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateServiceGroupWithResponse(ctx, serviceGroupId, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateSmartSceneWithBodyWithResponse]
func (client *Client) UpdateSmartSceneWithBody(ctx context.Context, sceneId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateSmartSceneResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateSmartSceneWithBodyWithResponse(ctx, sceneId, contentType, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateSmartSceneWithResponse]
func (client *Client) UpdateSmartScene(ctx context.Context, sceneId string, body api.UpdateSmartSceneJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateSmartSceneResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateSmartSceneWithResponse(ctx, sceneId, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateSpeakerWithBodyWithResponse]
func (client *Client) UpdateSpeakerWithBody(ctx context.Context, speakerId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateSpeakerResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateSpeakerWithBodyWithResponse(ctx, speakerId, contentType, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateSpeakerWithResponse]
func (client *Client) UpdateSpeaker(ctx context.Context, speakerId string, body api.UpdateSpeakerJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateSpeakerResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateSpeakerWithResponse(ctx, speakerId, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateTamperWithBodyWithResponse]
func (client *Client) UpdateTamperWithBody(ctx context.Context, tamperId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateTamperResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateTamperWithBodyWithResponse(ctx, tamperId, contentType, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateTamperWithResponse]
func (client *Client) UpdateTamper(ctx context.Context, tamperId string, body api.UpdateTamperJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateTamperResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateTamperWithResponse(ctx, tamperId, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateTemperatureWithBodyWithResponse]
func (client *Client) UpdateTemperatureWithBody(ctx context.Context, temperatureId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateTemperatureResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateTemperatureWithBodyWithResponse(ctx, temperatureId, contentType, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateTemperatureWithResponse]
func (client *Client) UpdateTemperature(ctx context.Context, temperatureId string, body api.UpdateTemperatureJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateTemperatureResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateTemperatureWithResponse(ctx, temperatureId, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateWifiConnectivityWithBodyWithResponse]
func (client *Client) UpdateWifiConnectivityWithBody(ctx context.Context, wifiConnectivityId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateWifiConnectivityResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateWifiConnectivityWithBodyWithResponse(ctx, wifiConnectivityId, contentType, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateWifiConnectivityWithResponse]
func (client *Client) UpdateWifiConnectivity(ctx context.Context, wifiConnectivityId string, body api.UpdateWifiConnectivityJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateWifiConnectivityResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateWifiConnectivityWithResponse(ctx, wifiConnectivityId, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateZgpConnectivityWithBodyWithResponse]
func (client *Client) UpdateZgpConnectivityWithBody(ctx context.Context, zgpConnectivityId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateZgpConnectivityResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateZgpConnectivityWithBodyWithResponse(ctx, zgpConnectivityId, contentType, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateZgpConnectivityWithResponse]
func (client *Client) UpdateZgpConnectivity(ctx context.Context, zgpConnectivityId string, body api.UpdateZgpConnectivityJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateZgpConnectivityResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateZgpConnectivityWithResponse(ctx, zgpConnectivityId, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateZigbeeConnectivityWithBodyWithResponse]
func (client *Client) UpdateZigbeeConnectivityWithBody(ctx context.Context, zigbeeConnectivityId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateZigbeeConnectivityResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateZigbeeConnectivityWithBodyWithResponse(ctx, zigbeeConnectivityId, contentType, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateZigbeeConnectivityWithResponse]
func (client *Client) UpdateZigbeeConnectivity(ctx context.Context, zigbeeConnectivityId string, body api.UpdateZigbeeConnectivityJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateZigbeeConnectivityResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateZigbeeConnectivityWithResponse(ctx, zigbeeConnectivityId, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateZigbeeDeviceDiscoveryWithBodyWithResponse]
func (client *Client) UpdateZigbeeDeviceDiscoveryWithBody(ctx context.Context, zigbeeDeviceDiscoveryId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateZigbeeDeviceDiscoveryResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateZigbeeDeviceDiscoveryWithBodyWithResponse(ctx, zigbeeDeviceDiscoveryId, contentType, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateZigbeeDeviceDiscoveryWithResponse]
func (client *Client) UpdateZigbeeDeviceDiscovery(ctx context.Context, zigbeeDeviceDiscoveryId string, body api.UpdateZigbeeDeviceDiscoveryJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateZigbeeDeviceDiscoveryResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateZigbeeDeviceDiscoveryWithResponse(ctx, zigbeeDeviceDiscoveryId, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateZoneWithBodyWithResponse]
func (client *Client) UpdateZoneWithBody(ctx context.Context, zoneId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateZoneResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateZoneWithBodyWithResponse(ctx, zoneId, contentType, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

// See [api.ClientWithResponsesInterface.UpdateZoneWithResponse]
func (client *Client) UpdateZone(ctx context.Context, zoneId string, body api.UpdateZoneJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateZoneResponse, error) {
	retry := true
	for {
		response, err := client.apiClient.UpdateZoneWithResponse(ctx, zoneId, body, reqEditors...)
		if err != nil {
			return nil, client.wrapSystemError(err)
		}
		retry, err = client.checkAPIResponse(response.HTTPResponse, response)
		if retry {
			retry = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return response, nil
	}
}

func (client *Client) prepareRequest() api.RequestEditorFn {
	return func(ctx context.Context, req *http.Request) error {
		for _, requestEditor := range client.requestEditors {
			err := requestEditor(ctx, req)
			if err != nil {
				return err
			}
		}
		return nil
	}
}

func (client *Client) operationID() string {
	pc, _, _, _ := runtime.Caller(3)
	caller := runtime.FuncForPC(pc)
	callerName := caller.Name()
	return callerName[strings.LastIndex(callerName, ".")+1:]
}

func (client *Client) wrapSystemError(err error) error {
	return fmt.Errorf("%w %s (cause: %w)", ErrClientFailure, client.operationID(), err)
}

func (client *Client) checkAPIResponse(httpResponse *http.Response, apiResponse any) (bool, error) {
	if client.checkAPIResponseHandler != nil {
		return client.checkAPIResponseHandler(httpResponse, apiResponse)
	}
	if 200 <= httpResponse.StatusCode && httpResponse.StatusCode < 300 {
		return false, nil
	}
	return false, fmt.Errorf("%w %s (status: %s)", ErrAPIFailure, client.operationID(), httpResponse.Status)
}

// ClientInterface defines the API interface implemented by Client.
type ClientInterface interface {
	// See [api.ClientWithResponsesInterface.AuthenticateWithBodyWithResponse]
	AuthenticateWithBody(ctx context.Context, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.AuthenticateResponse, error)
	// See [api.ClientWithResponsesInterface.AuthenticateWithResponse]
	Authenticate(ctx context.Context, body api.AuthenticateJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.AuthenticateResponse, error)
	// See [api.ClientWithResponsesInterface.CreateRoomWithBodyWithResponse]
	CreateRoomWithBody(ctx context.Context, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.CreateRoomResponse, error)
	// See [api.ClientWithResponsesInterface.CreateRoomWithResponse]
	CreateRoom(ctx context.Context, body api.CreateRoomJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.CreateRoomResponse, error)
	// See [api.ClientWithResponsesInterface.CreateSceneWithBodyWithResponse]
	CreateSceneWithBody(ctx context.Context, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.CreateSceneResponse, error)
	// See [api.ClientWithResponsesInterface.CreateSceneWithResponse]
	CreateScene(ctx context.Context, body api.CreateSceneJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.CreateSceneResponse, error)
	// See [api.ClientWithResponsesInterface.CreateSmartSceneWithBodyWithResponse]
	CreateSmartSceneWithBody(ctx context.Context, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.CreateSmartSceneResponse, error)
	// See [api.ClientWithResponsesInterface.CreateSmartSceneWithResponse]
	CreateSmartScene(ctx context.Context, body api.CreateSmartSceneJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.CreateSmartSceneResponse, error)
	// See [api.ClientWithResponsesInterface.CreateZoneWithBodyWithResponse]
	CreateZoneWithBody(ctx context.Context, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.CreateZoneResponse, error)
	// See [api.ClientWithResponsesInterface.CreateZoneWithResponse]
	CreateZone(ctx context.Context, body api.CreateZoneJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.CreateZoneResponse, error)
	// See [api.ClientWithResponsesInterface.DeleteDeviceWithResponse]
	DeleteDevice(ctx context.Context, deviceId string, reqEditors ...api.RequestEditorFn) (*api.DeleteDeviceResponse, error)
	// See [api.ClientWithResponsesInterface.DeleteRoomWithResponse]
	DeleteRoom(ctx context.Context, roomId string, reqEditors ...api.RequestEditorFn) (*api.DeleteRoomResponse, error)
	// See [api.ClientWithResponsesInterface.DeleteSceneWithResponse]
	DeleteScene(ctx context.Context, sceneId string, reqEditors ...api.RequestEditorFn) (*api.DeleteSceneResponse, error)
	// See [api.ClientWithResponsesInterface.DeleteSmartSceneWithResponse]
	DeleteSmartScene(ctx context.Context, sceneId string, reqEditors ...api.RequestEditorFn) (*api.DeleteSmartSceneResponse, error)
	// See [api.ClientWithResponsesInterface.DeleteZoneWithResponse]
	DeleteZone(ctx context.Context, zoneId string, reqEditors ...api.RequestEditorFn) (*api.DeleteZoneResponse, error)
	// See [api.ClientWithResponsesInterface.GetBehaviorInstanceWithResponse]
	GetBehaviorInstance(ctx context.Context, behaviorInstanceId string, reqEditors ...api.RequestEditorFn) (*api.GetBehaviorInstanceResponse, error)
	// See [api.ClientWithResponsesInterface.GetBehaviorInstancesWithResponse]
	GetBehaviorInstances(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetBehaviorInstancesResponse, error)
	// See [api.ClientWithResponsesInterface.GetBehaviorScriptWithResponse]
	GetBehaviorScript(ctx context.Context, behaviorScriptId string, reqEditors ...api.RequestEditorFn) (*api.GetBehaviorScriptResponse, error)
	// See [api.ClientWithResponsesInterface.GetBehaviorScriptsWithResponse]
	GetBehaviorScripts(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetBehaviorScriptsResponse, error)
	// See [api.ClientWithResponsesInterface.GetBellButtonWithResponse]
	GetBellButton(ctx context.Context, bellButtonId string, reqEditors ...api.RequestEditorFn) (*api.GetBellButtonResponse, error)
	// See [api.ClientWithResponsesInterface.GetBellButtonsWithResponse]
	GetBellButtons(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetBellButtonsResponse, error)
	// See [api.ClientWithResponsesInterface.GetBridgeHomeWithResponse]
	GetBridgeHome(ctx context.Context, bridgeHomeId string, reqEditors ...api.RequestEditorFn) (*api.GetBridgeHomeResponse, error)
	// See [api.ClientWithResponsesInterface.GetBridgeHomesWithResponse]
	GetBridgeHomes(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetBridgeHomesResponse, error)
	// See [api.ClientWithResponsesInterface.GetBridgeWithResponse]
	GetBridge(ctx context.Context, bridgeId string, reqEditors ...api.RequestEditorFn) (*api.GetBridgeResponse, error)
	// See [api.ClientWithResponsesInterface.GetBridgesWithResponse]
	GetBridges(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetBridgesResponse, error)
	// See [api.ClientWithResponsesInterface.GetButtonWithResponse]
	GetButton(ctx context.Context, buttonId string, reqEditors ...api.RequestEditorFn) (*api.GetButtonResponse, error)
	// See [api.ClientWithResponsesInterface.GetButtonsWithResponse]
	GetButtons(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetButtonsResponse, error)
	// See [api.ClientWithResponsesInterface.GetCameraMotionWithResponse]
	GetCameraMotion(ctx context.Context, cameraMotionId string, reqEditors ...api.RequestEditorFn) (*api.GetCameraMotionResponse, error)
	// See [api.ClientWithResponsesInterface.GetCameraMotionsWithResponse]
	GetCameraMotions(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetCameraMotionsResponse, error)
	// See [api.ClientWithResponsesInterface.GetContactWithResponse]
	GetContact(ctx context.Context, contactId string, reqEditors ...api.RequestEditorFn) (*api.GetContactResponse, error)
	// See [api.ClientWithResponsesInterface.GetContactsWithResponse]
	GetContacts(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetContactsResponse, error)
	// See [api.ClientWithResponsesInterface.GetConvenienceAreaMotionWithResponse]
	GetConvenienceAreaMotion(ctx context.Context, convenienceAreaMotionId string, reqEditors ...api.RequestEditorFn) (*api.GetConvenienceAreaMotionResponse, error)
	// See [api.ClientWithResponsesInterface.GetConvenienceAreaMotionsWithResponse]
	GetConvenienceAreaMotions(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetConvenienceAreaMotionsResponse, error)
	// See [api.ClientWithResponsesInterface.GetDevicePowerWithResponse]
	GetDevicePower(ctx context.Context, deviceId string, reqEditors ...api.RequestEditorFn) (*api.GetDevicePowerResponse, error)
	// See [api.ClientWithResponsesInterface.GetDevicePowersWithResponse]
	GetDevicePowers(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetDevicePowersResponse, error)
	// See [api.ClientWithResponsesInterface.GetDeviceSoftwareUpdateWithResponse]
	GetDeviceSoftwareUpdate(ctx context.Context, deviceSoftwareUpdateId string, reqEditors ...api.RequestEditorFn) (*api.GetDeviceSoftwareUpdateResponse, error)
	// See [api.ClientWithResponsesInterface.GetDeviceSoftwareUpdatesWithResponse]
	GetDeviceSoftwareUpdates(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetDeviceSoftwareUpdatesResponse, error)
	// See [api.ClientWithResponsesInterface.GetDeviceWithResponse]
	GetDevice(ctx context.Context, deviceId string, reqEditors ...api.RequestEditorFn) (*api.GetDeviceResponse, error)
	// See [api.ClientWithResponsesInterface.GetDevicesWithResponse]
	GetDevices(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetDevicesResponse, error)
	// See [api.ClientWithResponsesInterface.GetEntertainmentConfigurationWithResponse]
	GetEntertainmentConfiguration(ctx context.Context, entertainmentConfigurationId string, reqEditors ...api.RequestEditorFn) (*api.GetEntertainmentConfigurationResponse, error)
	// See [api.ClientWithResponsesInterface.GetEntertainmentConfigurationsWithResponse]
	GetEntertainmentConfigurations(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetEntertainmentConfigurationsResponse, error)
	// See [api.ClientWithResponsesInterface.GetEntertainmentWithResponse]
	GetEntertainment(ctx context.Context, entertainmentId string, reqEditors ...api.RequestEditorFn) (*api.GetEntertainmentResponse, error)
	// See [api.ClientWithResponsesInterface.GetEntertainmentsWithResponse]
	GetEntertainments(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetEntertainmentsResponse, error)
	// See [api.ClientWithResponsesInterface.GetEventStreamWithResponse]
	GetEventStream(ctx context.Context, params *api.GetEventStreamParams, reqEditors ...api.RequestEditorFn) (*api.GetEventStreamResponse, error)
	// See [api.ClientWithResponsesInterface.GetGeofenceClientWithResponse]
	GetGeofenceClient(ctx context.Context, geofenceClientId string, reqEditors ...api.RequestEditorFn) (*api.GetGeofenceClientResponse, error)
	// See [api.ClientWithResponsesInterface.GetGeofenceClientsWithResponse]
	GetGeofenceClients(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetGeofenceClientsResponse, error)
	// See [api.ClientWithResponsesInterface.GetGeolocationWithResponse]
	GetGeolocation(ctx context.Context, geolocationId string, reqEditors ...api.RequestEditorFn) (*api.GetGeolocationResponse, error)
	// See [api.ClientWithResponsesInterface.GetGeolocationsWithResponse]
	GetGeolocations(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetGeolocationsResponse, error)
	// See [api.ClientWithResponsesInterface.GetGroupedLightLevelWithResponse]
	GetGroupedLightLevel(ctx context.Context, groupedLightLevelId string, reqEditors ...api.RequestEditorFn) (*api.GetGroupedLightLevelResponse, error)
	// See [api.ClientWithResponsesInterface.GetGroupedLightLevelsWithResponse]
	GetGroupedLightLevels(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetGroupedLightLevelsResponse, error)
	// See [api.ClientWithResponsesInterface.GetGroupedLightWithResponse]
	GetGroupedLight(ctx context.Context, groupedLightId string, reqEditors ...api.RequestEditorFn) (*api.GetGroupedLightResponse, error)
	// See [api.ClientWithResponsesInterface.GetGroupedLightsWithResponse]
	GetGroupedLights(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetGroupedLightsResponse, error)
	// See [api.ClientWithResponsesInterface.GetGroupedMotionWithResponse]
	GetGroupedMotion(ctx context.Context, groupedMotionId string, reqEditors ...api.RequestEditorFn) (*api.GetGroupedMotionResponse, error)
	// See [api.ClientWithResponsesInterface.GetGroupedMotionsWithResponse]
	GetGroupedMotions(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetGroupedMotionsResponse, error)
	// See [api.ClientWithResponsesInterface.GetHomekitWithResponse]
	GetHomekit(ctx context.Context, homekitId string, reqEditors ...api.RequestEditorFn) (*api.GetHomekitResponse, error)
	// See [api.ClientWithResponsesInterface.GetHomekitsWithResponse]
	GetHomekits(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetHomekitsResponse, error)
	// See [api.ClientWithResponsesInterface.GetLightLevelWithResponse]
	GetLightLevel(ctx context.Context, lightId string, reqEditors ...api.RequestEditorFn) (*api.GetLightLevelResponse, error)
	// See [api.ClientWithResponsesInterface.GetLightLevelsWithResponse]
	GetLightLevels(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetLightLevelsResponse, error)
	// See [api.ClientWithResponsesInterface.GetLightWithResponse]
	GetLight(ctx context.Context, lightId string, reqEditors ...api.RequestEditorFn) (*api.GetLightResponse, error)
	// See [api.ClientWithResponsesInterface.GetLightsWithResponse]
	GetLights(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetLightsResponse, error)
	// See [api.ClientWithResponsesInterface.GetMatterFabricWithResponse]
	GetMatterFabric(ctx context.Context, matterFabricId string, reqEditors ...api.RequestEditorFn) (*api.GetMatterFabricResponse, error)
	// See [api.ClientWithResponsesInterface.GetMatterFabricsWithResponse]
	GetMatterFabrics(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetMatterFabricsResponse, error)
	// See [api.ClientWithResponsesInterface.GetMatterWithResponse]
	GetMatter(ctx context.Context, matterId string, reqEditors ...api.RequestEditorFn) (*api.GetMatterResponse, error)
	// See [api.ClientWithResponsesInterface.GetMattersWithResponse]
	GetMatters(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetMattersResponse, error)
	// See [api.ClientWithResponsesInterface.GetMotionAreaCandidateWithResponse]
	GetMotionAreaCandidate(ctx context.Context, motionAreaCandidateId string, reqEditors ...api.RequestEditorFn) (*api.GetMotionAreaCandidateResponse, error)
	// See [api.ClientWithResponsesInterface.GetMotionAreaCandidatesWithResponse]
	GetMotionAreaCandidates(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetMotionAreaCandidatesResponse, error)
	// See [api.ClientWithResponsesInterface.GetMotionAreaConfigurationWithResponse]
	GetMotionAreaConfiguration(ctx context.Context, motionAreaConfigurationId string, reqEditors ...api.RequestEditorFn) (*api.GetMotionAreaConfigurationResponse, error)
	// See [api.ClientWithResponsesInterface.GetMotionAreaConfigurationsWithResponse]
	GetMotionAreaConfigurations(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetMotionAreaConfigurationsResponse, error)
	// See [api.ClientWithResponsesInterface.GetMotionSensorWithResponse]
	GetMotionSensor(ctx context.Context, motionId string, reqEditors ...api.RequestEditorFn) (*api.GetMotionSensorResponse, error)
	// See [api.ClientWithResponsesInterface.GetMotionSensorsWithResponse]
	GetMotionSensors(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetMotionSensorsResponse, error)
	// See [api.ClientWithResponsesInterface.GetRelativeRotariesWithResponse]
	GetRelativeRotaries(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetRelativeRotariesResponse, error)
	// See [api.ClientWithResponsesInterface.GetRelativeRotaryWithResponse]
	GetRelativeRotary(ctx context.Context, relativeRotaryId string, reqEditors ...api.RequestEditorFn) (*api.GetRelativeRotaryResponse, error)
	// See [api.ClientWithResponsesInterface.GetResourcesWithResponse]
	GetResources(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetResourcesResponse, error)
	// See [api.ClientWithResponsesInterface.GetRoomWithResponse]
	GetRoom(ctx context.Context, roomId string, reqEditors ...api.RequestEditorFn) (*api.GetRoomResponse, error)
	// See [api.ClientWithResponsesInterface.GetRoomsWithResponse]
	GetRooms(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetRoomsResponse, error)
	// See [api.ClientWithResponsesInterface.GetSceneWithResponse]
	GetScene(ctx context.Context, sceneId string, reqEditors ...api.RequestEditorFn) (*api.GetSceneResponse, error)
	// See [api.ClientWithResponsesInterface.GetScenesWithResponse]
	GetScenes(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetScenesResponse, error)
	// See [api.ClientWithResponsesInterface.GetSecurityAreaMotionWithResponse]
	GetSecurityAreaMotion(ctx context.Context, securityAreaMotionId string, reqEditors ...api.RequestEditorFn) (*api.GetSecurityAreaMotionResponse, error)
	// See [api.ClientWithResponsesInterface.GetSecurityAreaMotionsWithResponse]
	GetSecurityAreaMotions(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetSecurityAreaMotionsResponse, error)
	// See [api.ClientWithResponsesInterface.GetServiceGroupWithResponse]
	GetServiceGroup(ctx context.Context, serviceGroupId string, reqEditors ...api.RequestEditorFn) (*api.GetServiceGroupResponse, error)
	// See [api.ClientWithResponsesInterface.GetServiceGroupsWithResponse]
	GetServiceGroups(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetServiceGroupsResponse, error)
	// See [api.ClientWithResponsesInterface.GetSmartSceneWithResponse]
	GetSmartScene(ctx context.Context, sceneId string, reqEditors ...api.RequestEditorFn) (*api.GetSmartSceneResponse, error)
	// See [api.ClientWithResponsesInterface.GetSmartScenesWithResponse]
	GetSmartScenes(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetSmartScenesResponse, error)
	// See [api.ClientWithResponsesInterface.GetSpeakerWithResponse]
	GetSpeaker(ctx context.Context, speakerId string, reqEditors ...api.RequestEditorFn) (*api.GetSpeakerResponse, error)
	// See [api.ClientWithResponsesInterface.GetSpeakersWithResponse]
	GetSpeakers(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetSpeakersResponse, error)
	// See [api.ClientWithResponsesInterface.GetTamperWithResponse]
	GetTamper(ctx context.Context, tamperId string, reqEditors ...api.RequestEditorFn) (*api.GetTamperResponse, error)
	// See [api.ClientWithResponsesInterface.GetTampersWithResponse]
	GetTampers(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetTampersResponse, error)
	// See [api.ClientWithResponsesInterface.GetTemperatureWithResponse]
	GetTemperature(ctx context.Context, temperatureId string, reqEditors ...api.RequestEditorFn) (*api.GetTemperatureResponse, error)
	// See [api.ClientWithResponsesInterface.GetTemperaturesWithResponse]
	GetTemperatures(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetTemperaturesResponse, error)
	// See [api.ClientWithResponsesInterface.GetWifiConnectivitiesWithResponse]
	GetWifiConnectivities(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetWifiConnectivitiesResponse, error)
	// See [api.ClientWithResponsesInterface.GetWifiConnectivityWithResponse]
	GetWifiConnectivity(ctx context.Context, wifiConnectivityId string, reqEditors ...api.RequestEditorFn) (*api.GetWifiConnectivityResponse, error)
	// See [api.ClientWithResponsesInterface.GetZgpConnectivitiesWithResponse]
	GetZgpConnectivities(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetZgpConnectivitiesResponse, error)
	// See [api.ClientWithResponsesInterface.GetZgpConnectivityWithResponse]
	GetZgpConnectivity(ctx context.Context, zgpConnectivityId string, reqEditors ...api.RequestEditorFn) (*api.GetZgpConnectivityResponse, error)
	// See [api.ClientWithResponsesInterface.GetZigbeeConnectivitiesWithResponse]
	GetZigbeeConnectivities(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetZigbeeConnectivitiesResponse, error)
	// See [api.ClientWithResponsesInterface.GetZigbeeConnectivityWithResponse]
	GetZigbeeConnectivity(ctx context.Context, zigbeeConnectivityId string, reqEditors ...api.RequestEditorFn) (*api.GetZigbeeConnectivityResponse, error)
	// See [api.ClientWithResponsesInterface.GetZigbeeDeviceDiscoveriesWithResponse]
	GetZigbeeDeviceDiscoveries(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetZigbeeDeviceDiscoveriesResponse, error)
	// See [api.ClientWithResponsesInterface.GetZigbeeDeviceDiscoveryWithResponse]
	GetZigbeeDeviceDiscovery(ctx context.Context, zigbeeDeviceDiscoveryId string, reqEditors ...api.RequestEditorFn) (*api.GetZigbeeDeviceDiscoveryResponse, error)
	// See [api.ClientWithResponsesInterface.GetZoneWithResponse]
	GetZone(ctx context.Context, zoneId string, reqEditors ...api.RequestEditorFn) (*api.GetZoneResponse, error)
	// See [api.ClientWithResponsesInterface.GetZonesWithResponse]
	GetZones(ctx context.Context, reqEditors ...api.RequestEditorFn) (*api.GetZonesResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateBehaviorInstanceWithBodyWithResponse]
	UpdateBehaviorInstanceWithBody(ctx context.Context, behaviorInstanceId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateBehaviorInstanceResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateBehaviorInstanceWithResponse]
	UpdateBehaviorInstance(ctx context.Context, behaviorInstanceId string, body api.UpdateBehaviorInstanceJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateBehaviorInstanceResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateBehaviorScriptWithBodyWithResponse]
	UpdateBehaviorScriptWithBody(ctx context.Context, behaviorScriptId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateBehaviorScriptResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateBehaviorScriptWithResponse]
	UpdateBehaviorScript(ctx context.Context, behaviorScriptId string, body api.UpdateBehaviorScriptJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateBehaviorScriptResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateBellButtonWithBodyWithResponse]
	UpdateBellButtonWithBody(ctx context.Context, bellButtonId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateBellButtonResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateBellButtonWithResponse]
	UpdateBellButton(ctx context.Context, bellButtonId string, body api.UpdateBellButtonJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateBellButtonResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateBridgeWithBodyWithResponse]
	UpdateBridgeWithBody(ctx context.Context, bridgeId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateBridgeResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateBridgeWithResponse]
	UpdateBridge(ctx context.Context, bridgeId string, body api.UpdateBridgeJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateBridgeResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateButtonWithBodyWithResponse]
	UpdateButtonWithBody(ctx context.Context, buttonId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateButtonResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateButtonWithResponse]
	UpdateButton(ctx context.Context, buttonId string, body api.UpdateButtonJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateButtonResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateCameraMotionWithBodyWithResponse]
	UpdateCameraMotionWithBody(ctx context.Context, cameraMotionId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateCameraMotionResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateCameraMotionWithResponse]
	UpdateCameraMotion(ctx context.Context, cameraMotionId string, body api.UpdateCameraMotionJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateCameraMotionResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateContactWithBodyWithResponse]
	UpdateContactWithBody(ctx context.Context, contactId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateContactResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateContactWithResponse]
	UpdateContact(ctx context.Context, contactId string, body api.UpdateContactJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateContactResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateConvenienceAreaMotionWithBodyWithResponse]
	UpdateConvenienceAreaMotionWithBody(ctx context.Context, convenienceAreaMotionId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateConvenienceAreaMotionResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateConvenienceAreaMotionWithResponse]
	UpdateConvenienceAreaMotion(ctx context.Context, convenienceAreaMotionId string, body api.UpdateConvenienceAreaMotionJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateConvenienceAreaMotionResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateDeviceSoftwareUpdateWithBodyWithResponse]
	UpdateDeviceSoftwareUpdateWithBody(ctx context.Context, deviceSoftwareUpdateId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateDeviceSoftwareUpdateResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateDeviceSoftwareUpdateWithResponse]
	UpdateDeviceSoftwareUpdate(ctx context.Context, deviceSoftwareUpdateId string, body api.UpdateDeviceSoftwareUpdateJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateDeviceSoftwareUpdateResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateDeviceWithBodyWithResponse]
	UpdateDeviceWithBody(ctx context.Context, deviceId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateDeviceResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateDeviceWithResponse]
	UpdateDevice(ctx context.Context, deviceId string, body api.UpdateDeviceJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateDeviceResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateEntertainmentConfigurationWithBodyWithResponse]
	UpdateEntertainmentConfigurationWithBody(ctx context.Context, entertainmentConfigurationId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateEntertainmentConfigurationResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateEntertainmentConfigurationWithResponse]
	UpdateEntertainmentConfiguration(ctx context.Context, entertainmentConfigurationId string, body api.UpdateEntertainmentConfigurationJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateEntertainmentConfigurationResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateEntertainmentWithBodyWithResponse]
	UpdateEntertainmentWithBody(ctx context.Context, entertainmentId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateEntertainmentResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateEntertainmentWithResponse]
	UpdateEntertainment(ctx context.Context, entertainmentId string, body api.UpdateEntertainmentJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateEntertainmentResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateGeofenceClientWithBodyWithResponse]
	UpdateGeofenceClientWithBody(ctx context.Context, geofenceClientId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateGeofenceClientResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateGeofenceClientWithResponse]
	UpdateGeofenceClient(ctx context.Context, geofenceClientId string, body api.UpdateGeofenceClientJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateGeofenceClientResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateGeolocationWithBodyWithResponse]
	UpdateGeolocationWithBody(ctx context.Context, geolocationId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateGeolocationResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateGeolocationWithResponse]
	UpdateGeolocation(ctx context.Context, geolocationId string, body api.UpdateGeolocationJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateGeolocationResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateGroupedLightLevelWithBodyWithResponse]
	UpdateGroupedLightLevelWithBody(ctx context.Context, groupedLightLevelId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateGroupedLightLevelResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateGroupedLightLevelWithResponse]
	UpdateGroupedLightLevel(ctx context.Context, groupedLightLevelId string, body api.UpdateGroupedLightLevelJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateGroupedLightLevelResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateGroupedLightWithBodyWithResponse]
	UpdateGroupedLightWithBody(ctx context.Context, groupedLightId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateGroupedLightResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateGroupedLightWithResponse]
	UpdateGroupedLight(ctx context.Context, groupedLightId string, body api.UpdateGroupedLightJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateGroupedLightResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateGroupedMotionWithBodyWithResponse]
	UpdateGroupedMotionWithBody(ctx context.Context, groupedMotionId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateGroupedMotionResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateGroupedMotionWithResponse]
	UpdateGroupedMotion(ctx context.Context, groupedMotionId string, body api.UpdateGroupedMotionJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateGroupedMotionResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateHomekitWithBodyWithResponse]
	UpdateHomekitWithBody(ctx context.Context, homekitId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateHomekitResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateHomekitWithResponse]
	UpdateHomekit(ctx context.Context, homekitId string, body api.UpdateHomekitJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateHomekitResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateLightLevelWithBodyWithResponse]
	UpdateLightLevelWithBody(ctx context.Context, lightId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateLightLevelResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateLightLevelWithResponse]
	UpdateLightLevel(ctx context.Context, lightId string, body api.UpdateLightLevelJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateLightLevelResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateLightWithBodyWithResponse]
	UpdateLightWithBody(ctx context.Context, lightId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateLightResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateLightWithResponse]
	UpdateLight(ctx context.Context, lightId string, body api.UpdateLightJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateLightResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateMatterFabricWithBodyWithResponse]
	UpdateMatterFabricWithBody(ctx context.Context, matterFabricId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateMatterFabricResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateMatterFabricWithResponse]
	UpdateMatterFabric(ctx context.Context, matterFabricId string, body api.UpdateMatterFabricJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateMatterFabricResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateMatterWithBodyWithResponse]
	UpdateMatterWithBody(ctx context.Context, matterId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateMatterResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateMatterWithResponse]
	UpdateMatter(ctx context.Context, matterId string, body api.UpdateMatterJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateMatterResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateMotionAreaCandidateWithBodyWithResponse]
	UpdateMotionAreaCandidateWithBody(ctx context.Context, motionAreaCandidateId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateMotionAreaCandidateResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateMotionAreaCandidateWithResponse]
	UpdateMotionAreaCandidate(ctx context.Context, motionAreaCandidateId string, body api.UpdateMotionAreaCandidateJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateMotionAreaCandidateResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateMotionAreaConfigurationWithBodyWithResponse]
	UpdateMotionAreaConfigurationWithBody(ctx context.Context, motionAreaConfigurationId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateMotionAreaConfigurationResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateMotionAreaConfigurationWithResponse]
	UpdateMotionAreaConfiguration(ctx context.Context, motionAreaConfigurationId string, body api.UpdateMotionAreaConfigurationJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateMotionAreaConfigurationResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateMotionSensorWithBodyWithResponse]
	UpdateMotionSensorWithBody(ctx context.Context, motionId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateMotionSensorResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateMotionSensorWithResponse]
	UpdateMotionSensor(ctx context.Context, motionId string, body api.UpdateMotionSensorJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateMotionSensorResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateRelativeRotaryWithBodyWithResponse]
	UpdateRelativeRotaryWithBody(ctx context.Context, relativeRotaryId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateRelativeRotaryResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateRelativeRotaryWithResponse]
	UpdateRelativeRotary(ctx context.Context, relativeRotaryId string, body api.UpdateRelativeRotaryJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateRelativeRotaryResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateRoomWithBodyWithResponse]
	UpdateRoomWithBody(ctx context.Context, roomId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateRoomResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateRoomWithResponse]
	UpdateRoom(ctx context.Context, roomId string, body api.UpdateRoomJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateRoomResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateSceneWithBodyWithResponse]
	UpdateSceneWithBody(ctx context.Context, sceneId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateSceneResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateSceneWithResponse]
	UpdateScene(ctx context.Context, sceneId string, body api.UpdateSceneJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateSceneResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateSecurityAreaMotionWithBodyWithResponse]
	UpdateSecurityAreaMotionWithBody(ctx context.Context, securityAreaMotionId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateSecurityAreaMotionResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateSecurityAreaMotionWithResponse]
	UpdateSecurityAreaMotion(ctx context.Context, securityAreaMotionId string, body api.UpdateSecurityAreaMotionJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateSecurityAreaMotionResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateServiceGroupWithBodyWithResponse]
	UpdateServiceGroupWithBody(ctx context.Context, serviceGroupId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateServiceGroupResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateServiceGroupWithResponse]
	UpdateServiceGroup(ctx context.Context, serviceGroupId string, body api.UpdateServiceGroupJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateServiceGroupResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateSmartSceneWithBodyWithResponse]
	UpdateSmartSceneWithBody(ctx context.Context, sceneId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateSmartSceneResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateSmartSceneWithResponse]
	UpdateSmartScene(ctx context.Context, sceneId string, body api.UpdateSmartSceneJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateSmartSceneResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateSpeakerWithBodyWithResponse]
	UpdateSpeakerWithBody(ctx context.Context, speakerId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateSpeakerResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateSpeakerWithResponse]
	UpdateSpeaker(ctx context.Context, speakerId string, body api.UpdateSpeakerJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateSpeakerResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateTamperWithBodyWithResponse]
	UpdateTamperWithBody(ctx context.Context, tamperId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateTamperResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateTamperWithResponse]
	UpdateTamper(ctx context.Context, tamperId string, body api.UpdateTamperJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateTamperResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateTemperatureWithBodyWithResponse]
	UpdateTemperatureWithBody(ctx context.Context, temperatureId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateTemperatureResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateTemperatureWithResponse]
	UpdateTemperature(ctx context.Context, temperatureId string, body api.UpdateTemperatureJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateTemperatureResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateWifiConnectivityWithBodyWithResponse]
	UpdateWifiConnectivityWithBody(ctx context.Context, wifiConnectivityId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateWifiConnectivityResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateWifiConnectivityWithResponse]
	UpdateWifiConnectivity(ctx context.Context, wifiConnectivityId string, body api.UpdateWifiConnectivityJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateWifiConnectivityResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateZgpConnectivityWithBodyWithResponse]
	UpdateZgpConnectivityWithBody(ctx context.Context, zgpConnectivityId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateZgpConnectivityResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateZgpConnectivityWithResponse]
	UpdateZgpConnectivity(ctx context.Context, zgpConnectivityId string, body api.UpdateZgpConnectivityJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateZgpConnectivityResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateZigbeeConnectivityWithBodyWithResponse]
	UpdateZigbeeConnectivityWithBody(ctx context.Context, zigbeeConnectivityId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateZigbeeConnectivityResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateZigbeeConnectivityWithResponse]
	UpdateZigbeeConnectivity(ctx context.Context, zigbeeConnectivityId string, body api.UpdateZigbeeConnectivityJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateZigbeeConnectivityResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateZigbeeDeviceDiscoveryWithBodyWithResponse]
	UpdateZigbeeDeviceDiscoveryWithBody(ctx context.Context, zigbeeDeviceDiscoveryId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateZigbeeDeviceDiscoveryResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateZigbeeDeviceDiscoveryWithResponse]
	UpdateZigbeeDeviceDiscovery(ctx context.Context, zigbeeDeviceDiscoveryId string, body api.UpdateZigbeeDeviceDiscoveryJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateZigbeeDeviceDiscoveryResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateZoneWithBodyWithResponse]
	UpdateZoneWithBody(ctx context.Context, zoneId string, contentType string, body io.Reader, reqEditors ...api.RequestEditorFn) (*api.UpdateZoneResponse, error)
	// See [api.ClientWithResponsesInterface.UpdateZoneWithResponse]
	UpdateZone(ctx context.Context, zoneId string, body api.UpdateZoneJSONRequestBody, reqEditors ...api.RequestEditorFn) (*api.UpdateZoneResponse, error)
}
