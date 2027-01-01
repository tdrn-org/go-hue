/*
 * Copyright (c) 2024-2027 Holger de Carne
 * SPDX-License-Identifier: Apache-2.0
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

// Package api contains the generated OpenAPI spec objects and functions.
package api

//go:generate go run github.com/tdrn-org/go-oapi-tools/cmd/generate generate.conf

import (
	_ "embed"
)

// The OpenAPI spec yaml file used to generate the API code.
//
//go:embed openhue.yaml
var OpenAPISpecYaml []byte

// The Hue API authentication header key.
const ApplicationKeyHeader = "hue-application-key"

// ResponseObject interface common to all API response objects.
type ResponseObject interface {
	// Status gets response status message.
	Status() string
	// StatusCode gets response status code.
	StatusCode() int
}
