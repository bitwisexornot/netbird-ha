package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/bitwisexornot/netbranch/management/server/testutil"
	"github.com/bitwisexornot/netbranch/upload-server/types"
)

func Test_S3HandlerGetUploadURL(t *testing.T) {
	fixtures := testutil.Fixtures(t)
	fixtures.RequireFixture(t, "S3", fixtures.S3Endpoint)
	endpoint, err := url.Parse(fixtures.S3Endpoint)
	if err != nil || endpoint.Host == "" || (endpoint.Scheme != "http" && endpoint.Scheme != "https") || endpoint.User != nil {
		t.Fatal("invalid S3 fixture endpoint")
	}
	if fixtures.S3AccessKey == "" || fixtures.S3SecretKey == "" {
		t.Fatal("S3 fixture credentials are missing")
	}
	const awsRegion = "us-east-1"
	awsEndpoint := fixtures.S3Endpoint
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	t.Setenv("AWS_REGION", awsRegion)
	t.Setenv("AWS_ENDPOINT_URL", awsEndpoint)
	t.Setenv("AWS_ENDPOINT_URL_S3", awsEndpoint)
	t.Setenv("AWS_ACCESS_KEY_ID", fixtures.S3AccessKey)
	t.Setenv("AWS_SECRET_ACCESS_KEY", fixtures.S3SecretKey)
	t.Setenv("AWS_SESSION_TOKEN", "")
	t.Setenv("AWS_CONFIG_FILE", "")
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", "")
	t.Setenv("AWS_PROFILE", "")

	cfg, err := config.LoadDefaultConfig(ctx,
		config.WithRegion(awsRegion),
		config.WithBaseEndpoint(awsEndpoint),
		config.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(fixtures.S3AccessKey, fixtures.S3SecretKey, "")),
	)
	require.NoError(t, err)

	client := s3.NewFromConfig(cfg, func(o *s3.Options) {
		o.UsePathStyle = true
		o.BaseEndpoint = cfg.BaseEndpoint
	})

	bucketName := "nb-fixture-" + uuid.NewString()
	_, err = client.CreateBucket(ctx, &s3.CreateBucketInput{
		Bucket: &bucketName,
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, err := client.DeleteBucket(ctx, &s3.DeleteBucketInput{Bucket: &bucketName})
		require.NoError(t, err)
	})

	list, err := client.ListBuckets(ctx, &s3.ListBucketsInput{})
	require.NoError(t, err)

	var names []string
	for _, bucket := range list.Buckets {
		if bucket.Name != nil {
			names = append(names, *bucket.Name)
		}
	}
	require.Contains(t, names, bucketName)

	t.Setenv(bucketVar, bucketName)

	mux := http.NewServeMux()
	err = configureS3Handlers(mux, newTestRateLimiter(t))
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodGet, types.GetURLPath+"?id=test-file", nil)
	req.Header.Set(types.ClientHeader, types.ClientHeaderValue)

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)

	var response types.GetURLResponse
	err = json.Unmarshal(rec.Body.Bytes(), &response)
	require.NoError(t, err)
	require.Contains(t, response.URL, "test-file/")
	require.NotEmpty(t, response.Key)
	require.Contains(t, response.Key, "test-file/")
}
