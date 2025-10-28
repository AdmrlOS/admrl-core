package image

import (
	"bytes"
	"encoding/gob"
	"time"
)

const AdmiralImageProtocol = "/admiral/image/1.0.0"

// Image describes a container image available on the host.
type Image struct {
	ID      string
	Tags    []string
	Created time.Time
	Size    int64
}

// CreateImageRequest is a request to pull/cache an image on the device.
type CreateImageRequest struct {
	ImageName string // e.g., "docker.io/library/ubuntu:latest"
}

// DeleteImageRequest is a request to delete an image from the device.
type DeleteImageRequest struct {
	ImageID string // The ID or name of the image to delete.
	Force   bool
}

// ListImagesRequest is a request to list images. It is empty for now but can be extended with filters.
type ListImagesRequest struct{}

// ListImagesResponse is the response containing the list of images.
type ListImagesResponse struct {
	Images []Image
}

func init() {
	// Register image API types
	gob.Register(Image{})
	gob.Register([]Image{})
	gob.Register(CreateImageRequest{})
	gob.Register(DeleteImageRequest{})
	gob.Register(ListImagesRequest{})
	gob.Register(ListImagesResponse{})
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
