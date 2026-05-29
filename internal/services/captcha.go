package services

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"math/rand"
	"strconv"
	"strings"
	"time"

	"goauth/internal/utils"

	"github.com/golang/freetype/truetype"
	"github.com/wenlng/go-captcha-assets/bindata/chars"
	"github.com/wenlng/go-captcha-assets/resources/fonts/fzshengsksjw"
	imagesV2 "github.com/wenlng/go-captcha-assets/resources/images_v2"
	"github.com/wenlng/go-captcha-assets/resources/shapes"
	"github.com/wenlng/go-captcha-assets/resources/tiles"
	"github.com/wenlng/go-captcha/v2/base/option"
	"github.com/wenlng/go-captcha/v2/click"
	"github.com/wenlng/go-captcha/v2/rotate"
	"github.com/wenlng/go-captcha/v2/slide"
)

type CaptchaMode string

const (
	CaptchaModeClickText  CaptchaMode = "click_text"
	CaptchaModeClickShape CaptchaMode = "click_shape"
	CaptchaModeSlide      CaptchaMode = "slide"
	CaptchaModeDrag       CaptchaMode = "drag"
	CaptchaModeRotate     CaptchaMode = "rotate"
	CaptchaModeRandom     CaptchaMode = "random"
)

type Captcha struct {
	ID          string `json:"captcha_id"`
	Type        string `json:"captcha_type"`
	Base64Data  string `json:"captcha_base64"`
	ThumbBase64 string `json:"thumb_base64"`
	TTL         int    `json:"ttl_seconds"`
	Hint        string `json:"hint"`
	Chars       string `json:"chars"`
	ThumbX      int    `json:"thumb_x"`
	ThumbY      int    `json:"thumb_y"`
	ThumbWidth  int    `json:"thumb_width"`
	ThumbHeight int    `json:"thumb_height"`
	Angle       int    `json:"angle"`
	InitX       int    `json:"init_x"`
	InitY       int    `json:"init_y"`
}

type ClickData struct {
	X     int    `json:"x"`
	Y     int    `json:"y"`
	Char  string `json:"char"`
	Index int    `json:"index"`
}

func (m CaptchaMode) IsValid() bool {
	switch m {
	case CaptchaModeClickText, CaptchaModeClickShape, CaptchaModeSlide, CaptchaModeDrag, CaptchaModeRotate, CaptchaModeRandom:
		return true
	}
	return false
}

func (m CaptchaMode) GetEffectiveMode() CaptchaMode {
	if m == CaptchaModeRandom {
		rand.Seed(time.Now().UnixNano())
		return []CaptchaMode{CaptchaModeClickText, CaptchaModeClickShape, CaptchaModeSlide, CaptchaModeDrag, CaptchaModeRotate}[rand.Intn(5)]
	}
	return m
}

var clickBuilder click.Builder
var slideBuilder slide.Builder
var dragBuilder slide.Builder
var rotateBuilder rotate.Builder

func InitCaptchaBuilders() error {
	font, err := fzshengsksjw.GetFont()
	if err != nil {
		return fmt.Errorf("加载字体失败: %w", err)
	}

	bgImages, err := imagesV2.GetImages()
	if err != nil {
		return fmt.Errorf("加载背景图片失败: %w", err)
	}
	shapeImages, err := shapes.GetShapes()
	if err != nil {
		return fmt.Errorf("加载图形资源失败: %w", err)
	}
	tileImages, err := tiles.GetTiles()
	if err != nil {
		return fmt.Errorf("加载滑块资源失败: %w", err)
	}
	slideGraphs := make([]*slide.GraphImage, 0, len(tileImages))
	for _, t := range tileImages {
		if t == nil {
			continue
		}
		slideGraphs = append(slideGraphs, &slide.GraphImage{
			OverlayImage: t.OverlayImage,
			ShadowImage:  t.ShadowImage,
			MaskImage:    t.MaskImage,
		})
	}

	clickBuilder = click.NewBuilder(
		click.WithImageSize(option.Size{Width: 320, Height: 200}),
		click.WithRangeLen(option.RangeVal{Min: 4, Max: 4}),
		click.WithRangeVerifyLen(option.RangeVal{Min: 4, Max: 4}),
		click.WithDisplayShadow(true),
	)
	clickBuilder.SetResources(
		click.WithChars(chars.GetChineseChars()),
		click.WithShapes(shapeImages),
		click.WithFonts([]*truetype.Font{font}),
		click.WithBackgrounds(bgImages),
	)

	slideBuilder = slide.NewBuilder(
		slide.WithImageSize(option.Size{Width: 300, Height: 200}),
	)
	slideBuilder.SetResources(
		slide.WithBackgrounds(bgImages),
		slide.WithGraphImages(slideGraphs),
	)

	dragBuilder = slide.NewBuilder(
		slide.WithImageSize(option.Size{Width: 300, Height: 200}),
		slide.WithGenGraphNumber(2),
	)
	dragBuilder.SetResources(
		slide.WithBackgrounds(bgImages),
		slide.WithGraphImages(slideGraphs),
	)

	rotateBuilder = rotate.NewBuilder(
		rotate.WithImageSquareSize(220),
	)
	rotateBuilder.SetResources(
		rotate.WithImages(bgImages),
	)

	return nil
}

type captchaRawData struct {
	ThumbBase64 string
	Data        string
	BlockX      int
	BlockY      int
	BlockWidth  int
	BlockHeight int
	Angle       int
	InitX       int
	InitY       int
}

func GenerateCaptcha(db *sql.DB, ip, scene string, ttlSeconds int, mode CaptchaMode) (*Captcha, error) {
	if clickBuilder == nil {
		if err := InitCaptchaBuilders(); err != nil {
			return nil, err
		}
	}
	if ttlSeconds <= 0 {
		ttlSeconds = 180
	}

	effectiveMode := mode.GetEffectiveMode()

	var captchaType, base64Data, hint, charsStr string
	var raw *captchaRawData
	var err error

	switch effectiveMode {
	case CaptchaModeClickText:
		captchaType = "click_text"
		base64Data, charsStr, raw, err = generateClickTextCaptcha()
		hint = "请依次点击图中的字符"
	case CaptchaModeClickShape:
		captchaType = "click_shape"
		base64Data, charsStr, raw, err = generateClickShapeCaptcha()
		hint = "请依次点击图中的图形"
	case CaptchaModeSlide:
		captchaType = "slide"
		base64Data, raw, err = generateSlideCaptcha()
		hint = "请向右拖动底部滑块完成拼图"
	case CaptchaModeDrag:
		captchaType = "drag"
		base64Data, raw, err = generateDragCaptcha()
		hint = "请拖曳图片中的拼图碎片到正确位置"
	case CaptchaModeRotate:
		captchaType = "rotate"
		base64Data, raw, err = generateRotateCaptcha()
		hint = "请拖动底部滑块旋转图片至正确角度"
	default:
		return nil, fmt.Errorf("unsupported captcha mode")
	}
	if err != nil {
		return nil, err
	}

	id := utils.RandomHex(12)
	expiresAt := time.Now().Add(time.Duration(ttlSeconds) * time.Second).Format(time.RFC3339)
	if _, err := db.Exec(`INSERT INTO captcha_challenges(id,scene,answer_hash,ip,expires_at) VALUES(?,?,?,?,?)`,
		id, scene, raw.Data, ip, expiresAt); err != nil {
		return nil, err
	}

	return &Captcha{
		ID:          id,
		Type:        captchaType,
		Base64Data:  base64Data,
		ThumbBase64: raw.ThumbBase64,
		TTL:         ttlSeconds,
		Hint:        hint,
		Chars:       charsStr,
		ThumbX:      raw.BlockX,
		ThumbY:      raw.BlockY,
		ThumbWidth:  raw.BlockWidth,
		ThumbHeight: raw.BlockHeight,
		Angle:       raw.Angle,
		InitX:       raw.InitX,
		InitY:       raw.InitY,
	}, nil
}

func generateClickTextCaptcha() (string, string, *captchaRawData, error) {
	capt := clickBuilder.Make()
	if capt == nil {
		return "", "", nil, fmt.Errorf("生成文字点选验证码失败")
	}
	data, err := capt.Generate()
	if err != nil {
		return "", "", nil, err
	}
	masterData, err := data.GetMasterImage().ToBase64Data()
	if err != nil {
		return "", "", nil, err
	}
	thumbData, err := data.GetThumbImage().ToBase64Data()
	if err != nil {
		return "", "", nil, err
	}
	dots := data.GetData()
	var charsStr string
	clickData := make([]ClickData, 0, len(dots))
	for i, dot := range dots {
		if i > 0 {
			charsStr += " "
		}
		charsStr += dot.Text
		clickData = append(clickData, ClickData{X: dot.X, Y: dot.Y, Char: dot.Text, Index: i + 1})
	}
	rawJSON, _ := json.Marshal(clickData)
	return "data:image/jpeg;base64," + masterData,
		charsStr,
		&captchaRawData{ThumbBase64: "data:image/png;base64," + thumbData, Data: string(rawJSON)},
		nil
}

func generateClickShapeCaptcha() (string, string, *captchaRawData, error) {
	capt := clickBuilder.MakeShape()
	if capt == nil {
		return "", "", nil, fmt.Errorf("生成图形点选验证码失败")
	}
	data, err := capt.Generate()
	if err != nil {
		return "", "", nil, err
	}
	masterData, err := data.GetMasterImage().ToBase64Data()
	if err != nil {
		return "", "", nil, err
	}
	thumbData, err := data.GetThumbImage().ToBase64Data()
	if err != nil {
		return "", "", nil, err
	}
	dots := data.GetData()
	var shapesStr string
	clickData := make([]ClickData, 0, len(dots))
	for i, dot := range dots {
		if i > 0 {
			shapesStr += " "
		}
		shapesStr += dot.Shape
		clickData = append(clickData, ClickData{X: dot.X, Y: dot.Y, Char: dot.Shape, Index: i + 1})
	}
	rawJSON, _ := json.Marshal(clickData)
	return "data:image/jpeg;base64," + masterData,
		shapesStr,
		&captchaRawData{ThumbBase64: "data:image/png;base64," + thumbData, Data: string(rawJSON)},
		nil
}

func generateSlideCaptcha() (string, *captchaRawData, error) {
	capt := slideBuilder.Make()
	if capt == nil {
		return "", nil, fmt.Errorf("生成滑动验证码失败")
	}
	data, err := capt.Generate()
	if err != nil {
		return "", nil, err
	}
	masterData, err := data.GetMasterImage().ToBase64Data()
	if err != nil {
		return "", nil, err
	}
	tileData, err := data.GetTileImage().ToBase64Data()
	if err != nil {
		return "", nil, err
	}
	block := data.GetData()
	return "data:image/jpeg;base64," + masterData,
		&captchaRawData{
			ThumbBase64: "data:image/png;base64," + tileData,
			Data:        fmt.Sprintf("slide:%d,%d", block.X, block.Y),
			BlockX:      block.X, BlockY: block.Y,
			BlockWidth: block.Width, BlockHeight: block.Height,
			InitX: block.DX, InitY: block.DY,
		}, nil
}

func generateDragCaptcha() (string, *captchaRawData, error) {
	capt := dragBuilder.MakeDragDrop()
	if capt == nil {
		return "", nil, fmt.Errorf("生成拖拽滑块验证码失败")
	}
	data, err := capt.Generate()
	if err != nil {
		return "", nil, err
	}
	masterData, err := data.GetMasterImage().ToBase64Data()
	if err != nil {
		return "", nil, err
	}
	tileData, err := data.GetTileImage().ToBase64Data()
	if err != nil {
		return "", nil, err
	}
	block := data.GetData()
	return "data:image/jpeg;base64," + masterData,
		&captchaRawData{
			ThumbBase64: "data:image/png;base64," + tileData,
			Data:        fmt.Sprintf("drag:%d,%d", block.X, block.Y),
			BlockX:      block.X, BlockY: block.Y,
			BlockWidth: block.Width, BlockHeight: block.Height,
			InitX: block.DX, InitY: block.DY,
		}, nil
}

func generateRotateCaptcha() (string, *captchaRawData, error) {
	capt := rotateBuilder.Make()
	if capt == nil {
		return "", nil, fmt.Errorf("生成旋转验证码失败")
	}
	data, err := capt.Generate()
	if err != nil {
		return "", nil, err
	}
	masterData, err := data.GetMasterImage().ToBase64Data()
	if err != nil {
		return "", nil, err
	}
	thumbData, err := data.GetThumbImage().ToBase64Data()
	if err != nil {
		return "", nil, err
	}
	block := data.GetData()
	return "data:image/png;base64," + masterData,
		&captchaRawData{
			ThumbBase64: "data:image/png;base64," + thumbData,
			Data:        fmt.Sprintf("rotate:%d", block.Angle),
			Angle:       block.Angle,
			BlockWidth:  block.Width, BlockHeight: block.Height,
		}, nil
}

func VerifyCaptcha(db *sql.DB, id, answer, ip string) (bool, bool, error) {
	return VerifyCaptchaWithConsume(db, id, answer, ip, true)
}

func VerifyCaptchaWithConsume(db *sql.DB, id, answer, ip string, consume bool) (bool, bool, error) {
	var scene, rawData, storedIP, expiresAt string
	var used, attempts int
	err := db.QueryRow(`SELECT scene,answer_hash,ip,used,expires_at,attempts FROM captcha_challenges WHERE id=?`, id).
		Scan(&scene, &rawData, &storedIP, &used, &expiresAt, &attempts)
	if err != nil {
		return false, false, err
	}
	if used == 1 {
		return false, false, nil
	}
	exp, err := time.Parse(time.RFC3339, expiresAt)
	if err != nil || time.Now().After(exp) {
		return false, false, nil
	}
	if storedIP != "" && storedIP != ip {
		return false, false, nil
	}

	answer = strings.TrimSpace(answer)
	const failureLimit = 5
	incrAttempt := func() (bool, error) {
		attempts++
		if attempts >= failureLimit {
			_, err := db.Exec(`UPDATE captcha_challenges SET attempts=?,used=1 WHERE id=?`, attempts, id)
			return true, err
		}
		_, err := db.Exec(`UPDATE captcha_challenges SET attempts=? WHERE id=?`, attempts, id)
		return false, err
	}

	if strings.HasPrefix(rawData, "[") {
		var clickData []ClickData
		if err := json.Unmarshal([]byte(rawData), &clickData); err != nil {
			return false, false, nil
		}
		answerPoints := strings.Split(answer, ",")
		if len(answerPoints) != len(clickData)*2 {
			refreshRequired, err := incrAttempt()
			return false, refreshRequired, err
		}
		for i := 0; i < len(clickData); i++ {
			actualX, _ := strconv.Atoi(answerPoints[i*2])
			actualY, _ := strconv.Atoi(answerPoints[i*2+1])
			if abs(clickData[i].X-actualX) > 30 || abs(clickData[i].Y-actualY) > 30 {
				refreshRequired, err := incrAttempt()
				return false, refreshRequired, err
			}
		}
	} else if strings.HasPrefix(rawData, "slide:") || strings.HasPrefix(rawData, "drag:") {
		dataStr := strings.TrimPrefix(strings.TrimPrefix(rawData, "slide:"), "drag:")
		parts := strings.Split(dataStr, ",")
		if len(parts) != 2 {
			refreshRequired, err := incrAttempt()
			return false, refreshRequired, err
		}
		expectedX, _ := strconv.Atoi(strings.TrimSpace(parts[0]))
		expectedY, _ := strconv.Atoi(strings.TrimSpace(parts[1]))
		answerParts := strings.Split(answer, ",")
		actualX, _ := strconv.Atoi(strings.TrimSpace(answerParts[0]))
		actualY := expectedY
		if len(answerParts) >= 2 {
			if ay, err := strconv.Atoi(strings.TrimSpace(answerParts[1])); err == nil {
				actualY = ay
			}
		}
		padding := 40
		if strings.HasPrefix(rawData, "drag:") {
			padding = 55
		}
		if !slide.Validate(actualX, actualY, expectedX, expectedY, padding) {
			refreshRequired, err := incrAttempt()
			return false, refreshRequired, err
		}
	} else if strings.HasPrefix(rawData, "rotate:") {
		expectedAngle, _ := strconv.Atoi(strings.TrimPrefix(rawData, "rotate:"))
		actualAngle, err := strconv.Atoi(answer)
		if err != nil {
			refreshRequired, err := incrAttempt()
			return false, refreshRequired, err
		}
		if !rotate.Validate(actualAngle, expectedAngle, 30) {
			refreshRequired, err := incrAttempt()
			return false, refreshRequired, err
		}
	} else {
		if answer != rawData {
			refreshRequired, err := incrAttempt()
			return false, refreshRequired, err
		}
	}

	if consume {
		_, _ = db.Exec(`UPDATE captcha_challenges SET used=1 WHERE id=?`, id)
	}
	return true, false, nil
}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}
