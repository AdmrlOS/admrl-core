package image

import (
	"bytes"
	"encoding/gob"
	"time"
)

const AdmiralImageProtocol = "/admiral/image/1.0.0"
const AdmiralCacheManifestProtocol = "/admiral/image/cache_manifest/1.0.0"

// Image describes a container image available on the host.
type Image struct {
	ID      string    `json:"id" cbor:"id"`
	Tags    []string  `json:"tags,omitempty" cbor:"tags,omitempty"`
	Created time.Time `json:"created" cbor:"created"`
	Size    int64     `json:"size" cbor:"size"`
}

// CreateImageRequest is a request to pull/cache an image on the device.
type CreateImageRequest struct {
	ImageName string `json:"imageName" cbor:"imageName"` // e.g., "docker.io/library/ubuntu:latest"
}

// ImageManifest defines the set of images that should be cached on a node.
type ImageManifest struct {
	ImageNames []string `json:"imageNames" cbor:"imageNames"`
}

// GetCacheManifestRequest is a request from an edge node for its cache manifest.
type GetCacheManifestRequest struct{}

// DeleteImageRequest is a request to delete an image from the device.
type DeleteImageRequest struct {
	// The ID or name of the image to delete.
	ImageID string `json:"imageId" cbor:"imageId"`
	Force   bool   `json:"force" cbor:"force"`
}

// ListImagesRequest is a request to list images. It is empty for now but can be extended with filters.
type ListImagesRequest struct{}

// ListImagesResponse is the response containing the list of images.
type ListImagesResponse struct {
	Images []Image `json:"images,omitempty" cbor:"images,omitempty"`
	Error  string  `json:"error,omitempty" cbor:"error,omitempty"`
}

// DeleteImageResponse is the response to a DeleteImageRequest.
type DeleteImageResponse struct {
	Error string `json:"error,omitempty" cbor:"error,omitempty"` // Empty if successful
}

// ImageManagementMessage is an envelope for all image-related p2p communication.
type ImageManagementMessage struct {
	// Requests - one of these should be set
	ListRequest   *ListImagesRequest  `json:"listRequest,omitempty" cbor:"listRequest,omitempty"`
	DeleteRequest *DeleteImageRequest `json:"deleteRequest,omitempty" cbor:"deleteRequest,omitempty"`

	// Responses - one of these will be set
	ListResponse   *ListImagesResponse  `json:"listResponse,omitempty" cbor:"listResponse,omitempty"`
	DeleteResponse *DeleteImageResponse `json:"deleteResponse,omitempty" cbor:"deleteResponse,omitempty"`
}

func init() {
	// Register image API types
	gob.Register(Image{})
	gob.Register([]Image{})
	gob.Register(CreateImageRequest{})
	gob.Register(ImageManifest{})
	gob.Register(GetCacheManifestRequest{})
	gob.Register(DeleteImageRequest{})
	gob.Register(ListImagesRequest{})
	gob.Register(ListImagesResponse{})
	gob.Register(DeleteImageResponse{})
	gob.Register(ImageManagementMessage{})
}

// Encode serializes the Image using gob encoding
func (c *Image) Encode() ([]byte, error) {
	var buf bytes.Buffer
	encoder := gob.NewEncoder(&buf)
	if err := encoder.Encode(c); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// DecodeImage deserializes a Image from gob encoding
func DecodeImage(data []byte) (*Image, error) {
	var image Image
	buf := bytes.NewBuffer(data)
	decoder := gob.NewDecoder(buf)
	if err := decoder.Decode(&image); err != nil {
		return nil, err
	}
	return &image, nil
}

// DecodeImageManifest deserializes a ImageManifest from gob encoding
func DecodeImageManifest(data []byte) (*ImageManifest, error) {
	var manifest ImageManifest
	buf := bytes.NewBuffer(data)
	decoder := gob.NewDecoder(buf)
	if err := decoder.Decode(&manifest); err != nil {
		return nil, err
	}
	return &manifest, nil
}
